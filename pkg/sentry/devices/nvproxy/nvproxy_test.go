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
	goContext "context"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
)

func TestInit(t *testing.T) {
	// Test that initializing all driverABI works (does not panic or anything).
	Init()
	for _, abi := range abis {
		abi.cons()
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

type fakeMappingSpace struct {
	mu          sync.Mutex
	invalidated []hostarch.AddrRange
	opts        []memmap.InvalidateOpts
}

// Invalidate implements memmap.MappingSpace.Invalidate.
func (ms *fakeMappingSpace) Invalidate(ar hostarch.AddrRange, opts memmap.InvalidateOpts) {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	ms.invalidated = append(ms.invalidated, ar)
	ms.opts = append(ms.opts, opts)
}

// takeInvalidations returns and clears recorded invalidation events.
func (ms *fakeMappingSpace) takeInvalidations() ([]hostarch.AddrRange, []memmap.InvalidateOpts) {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	ars := ms.invalidated
	opts := ms.opts
	ms.invalidated = nil
	ms.opts = nil
	return ars, opts
}

// TestFrontendFDMappingCopyAndRemove checks CopyMapping and RemoveMapping tracking.
func TestFrontendFDMappingCopyAndRemove(t *testing.T) {
	ctx := context.Background()
	src := hostarch.AddrRange{Start: 0x1000, End: 0x3000}
	dst := hostarch.AddrRange{Start: 0x4000, End: 0x6000}

	fd := &frontendFD{dev: &frontendDevice{nvp: &nvproxy{}}}
	ms := &fakeMappingSpace{}

	// Add src, copy to dst, and remove src so only dst remains tracked.
	if err := fd.AddMapping(ctx, ms, src, 0 /* offset */, true /* writable */); err != nil {
		t.Fatalf("AddMapping(src) failed: %v", err)
	}
	if err := fd.CopyMapping(ctx, ms, src, dst, 0 /* offset */, true /* writable */); err != nil {
		t.Fatalf("CopyMapping(src->dst) failed: %v", err)
	}
	fd.RemoveMapping(ctx, ms, src, 0 /* offset */, true /* writable */)

	// Verify invalidation reaches only the copied destination range.
	if err := fd.InvalidateUnsavable(ctx); err != nil {
		t.Fatalf("InvalidateUnsavable() failed: %v", err)
	}
	got, opts := ms.takeInvalidations()
	if len(got) != 1 || got[0] != dst {
		t.Fatalf("invalidated ranges = %v, want [%v]", got, dst)
	}
	if opts[0].InvalidatePrivate {
		t.Errorf("InvalidatePrivate = true, want false")
	}

	// Remove dst and confirm subsequent invalidation touches nothing.
	fd.RemoveMapping(ctx, ms, dst, 0 /* offset */, true /* writable */)
	if err := fd.InvalidateUnsavable(ctx); err != nil {
		t.Fatalf("post remove InvalidateUnsavable() failed: %v", err)
	}
	if got, _ := ms.takeInvalidations(); len(got) != 0 {
		t.Fatalf("post remove invalidated ranges = %v, want empty", got)
	}
}

// TestFrontendFDInvalidateCheckRestorable checks unrestorable objects block unmap.
func TestFrontendFDInvalidateCheckRestorable(t *testing.T) {
	ctx := context.Background()
	ar := hostarch.AddrRange{Start: 0x1000, End: 0x3000}

	clientHandle := nvgpu.Handle{Val: 1}
	objHandle := nvgpu.Handle{Val: 2}
	client := &rootClient{
		object:    object{handle: clientHandle},
		resources: map[nvgpu.Handle]*object{},
	}
	client.resources[objHandle] = &object{
		client: client,
		handle: objHandle,
		impl:   &miscObject{},
	}
	nvp := &nvproxy{
		clients: map[nvgpu.Handle]*rootClient{clientHandle: client},
	}
	fd := &frontendFD{dev: &frontendDevice{nvp: nvp}}
	ms := &fakeMappingSpace{}
	if err := fd.AddMapping(ctx, ms, ar, 0 /* offset */, true /* writable */); err != nil {
		t.Fatalf("AddMapping failed: %v", err)
	}

	// Refuse invalidation before unmapping when unrestorable objects exist.
	if err := fd.InvalidateUnsavable(ctx); err == nil {
		t.Fatalf("InvalidateUnsavable() with miscObject succeeded, want error")
	}
	if got, _ := ms.takeInvalidations(); len(got) != 0 {
		t.Fatalf("rejected save invalidated ranges = %v, want empty", got)
	}

	// Allow invalidation once all tracked RM objects are restorable.
	client.resources[objHandle].impl = &rmAllocObject{}
	if err := fd.InvalidateUnsavable(ctx); err != nil {
		t.Fatalf("InvalidateUnsavable() with restorable objects failed: %v", err)
	}
	if got, _ := ms.takeInvalidations(); len(got) != 1 || got[0] != ar {
		t.Fatalf("restorable save invalidated ranges = %v, want [%v]", got, ar)
	}
}

// TestFrontendFDMappingConcurrency hammers mapping ops and invalidation concurrently.
func TestFrontendFDMappingConcurrency(t *testing.T) {
	ctx := context.Background()
	arKeep := hostarch.AddrRange{Start: 0x1000, End: 0x3000}
	arTmp1 := hostarch.AddrRange{Start: 0x4000, End: 0x6000}
	arTmp2 := hostarch.AddrRange{Start: 0x7000, End: 0x9000}

	fd := &frontendFD{dev: &frontendDevice{nvp: &nvproxy{}}}

	// Register one permanent mapping that must survive the concurrent workers.
	keepMS := &fakeMappingSpace{}
	if err := fd.AddMapping(ctx, keepMS, arKeep, 0 /* offset */, true /* writable */); err != nil {
		t.Fatalf("AddMapping(arKeep) failed: %v", err)
	}

	// Spawn workers racing Add/Copy/Remove against InvalidateUnsavable.
	const workers = 4
	const iters = 250
	workerSpaces := make([]*fakeMappingSpace, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		ms := &fakeMappingSpace{}
		workerSpaces[w] = ms
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				if err := fd.AddMapping(ctx, ms, arTmp1, 0 /* offset */, true /* writable */); err != nil {
					t.Errorf("AddMapping failed: %v", err)
					return
				}
				if err := fd.CopyMapping(ctx, ms, arTmp1, arTmp2, 0 /* offset */, true /* writable */); err != nil {
					t.Errorf("CopyMapping failed: %v", err)
					return
				}
				if err := fd.InvalidateUnsavable(ctx); err != nil {
					t.Errorf("InvalidateUnsavable failed: %v", err)
					return
				}
				fd.RemoveMapping(ctx, ms, arTmp1, 0 /* offset */, true /* writable */)
				fd.RemoveMapping(ctx, ms, arTmp2, 0 /* offset */, true /* writable */)
			}
		}()
	}
	wg.Wait()

	// Clear mid race invalidations and verify only arKeep remains mapped.
	keepMS.takeInvalidations()
	for _, ms := range workerSpaces {
		ms.takeInvalidations()
	}
	if err := fd.InvalidateUnsavable(ctx); err != nil {
		t.Fatalf("post join InvalidateUnsavable() failed: %v", err)
	}
	got, opts := keepMS.takeInvalidations()
	if len(got) != 1 || got[0] != arKeep {
		t.Fatalf("keepMS invalidated ranges = %v, want [%v]", got, arKeep)
	}
	if opts[0].InvalidatePrivate {
		t.Errorf("keepMS InvalidatePrivate = true, want false")
	}
	for i, ms := range workerSpaces {
		if got, _ := ms.takeInvalidations(); len(got) != 0 {
			t.Errorf("worker[%d] still had mappings invalidated: %v", i, got)
		}
	}
	fd.RemoveMapping(ctx, keepMS, arKeep, 0 /* offset */, true /* writable */)
}

// createTestDeviceMemFD allocates a memfd populated with fillByte across pages.
func createTestDeviceMemFD(t *testing.T, size int, fillByte byte) int {
	t.Helper()
	fd, err := memutil.CreateMemFD("nvproxy-test-dev", 0 /* flags */)
	if err != nil {
		t.Fatalf("CreateMemFD failed: %v", err)
	}
	data := bytes.Repeat([]byte{fillByte}, size)
	if n, err := unix.Pwrite(fd, data, 0 /* offset */); err != nil || n != size {
		unix.Close(fd)
		t.Fatalf("Pwrite(%d) = (%d, %v), want (%d, nil)", size, n, err, size)
	}
	return fd
}

// newTestMemoryFile allocates a standalone MemoryFile for restore testing.
func newTestMemoryFile(t *testing.T) *pgalloc.MemoryFile {
	t.Helper()
	memfd, err := memutil.CreateMemFD("nvproxy-test-mf", 0 /* flags */)
	if err != nil {
		t.Fatalf("CreateMemFD failed: %v", err)
	}
	memfile := os.NewFile(uintptr(memfd), "nvproxy-test-mf")
	mf, err := pgalloc.NewMemoryFile(memfile, pgalloc.MemoryFileOpts{
		DisableMemoryAccounting: true,
	})
	if err != nil {
		memfile.Close()
		t.Fatalf("NewMemoryFile failed: %v", err)
	}
	t.Cleanup(mf.Destroy)
	return mf
}

var registerFakeNvDevicePlatformOnce sync.Once

// fakeNvDeviceAddressSpace is a no op platform.AddressSpace for MM unit tests.
type fakeNvDeviceAddressSpace struct {
	platform.AddressSpace
}

// MapFile implements platform.AddressSpace.MapFile.
func (*fakeNvDeviceAddressSpace) MapFile(hostarch.Addr, memmap.File, memmap.FileRange, hostarch.AccessType, bool) error {
	return nil
}

// Unmap implements platform.AddressSpace.Unmap.
func (*fakeNvDeviceAddressSpace) Unmap(hostarch.Addr, uint64) {}

// Release implements platform.AddressSpace.Release.
func (*fakeNvDeviceAddressSpace) Release() {}

// PreFork implements platform.AddressSpace.PreFork.
func (*fakeNvDeviceAddressSpace) PreFork() {}

// PostFork implements platform.AddressSpace.PostFork.
func (*fakeNvDeviceAddressSpace) PostFork() {}

// fakeNvDevicePlatform is a savable minimal platform.Platform for MM tests.
type fakeNvDevicePlatform struct {
	platform.Platform
}

// SupportsAddressSpaceIO implements platform.Platform.SupportsAddressSpaceIO.
func (*fakeNvDevicePlatform) SupportsAddressSpaceIO() bool { return false }

// MapUnit implements platform.Platform.MapUnit.
func (*fakeNvDevicePlatform) MapUnit() uint64 { return 0 }

// MinUserAddress implements platform.Platform.MinUserAddress.
func (*fakeNvDevicePlatform) MinUserAddress() hostarch.Addr { return 0x10000 }

// MaxUserAddress implements platform.Platform.MaxUserAddress.
func (*fakeNvDevicePlatform) MaxUserAddress() hostarch.Addr { return 0x7f0000000000 }

// NewAddressSpace implements platform.Platform.NewAddressSpace.
func (*fakeNvDevicePlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return &fakeNvDeviceAddressSpace{}, nil
}

// StateTypeName implements state.Type.StateTypeName.
func (*fakeNvDevicePlatform) StateTypeName() string { return "nvproxy.fakeNvDevicePlatform" }

// StateFields implements state.Type.StateFields.
func (*fakeNvDevicePlatform) StateFields() []string { return nil }

// StateSave implements state.SaverLoader.StateSave.
func (*fakeNvDevicePlatform) StateSave(state.Sink) {}

// StateLoad implements state.SaverLoader.StateLoad.
func (*fakeNvDevicePlatform) StateLoad(goContext.Context, state.Source) {}

type deviceMMEnv struct {
	ctx        context.Context
	mf         *pgalloc.MemoryFile
	m          *mm.MemoryManager
	sharedAddr hostarch.Addr
	privAddr   hostarch.Addr
	cowAddr    hostarch.Addr
}

// newFakeFrontendFD wraps memfd in a frontendFD with cleanup registered.
func newFakeFrontendFD(t *testing.T, memfd int, length uint64) *frontendFD {
	t.Helper()
	Init()
	fd := &frontendFD{dev: &frontendDevice{nvp: &nvproxy{version: LatestDriver()}}}
	fd.memmapFile.SetFD(memfd)
	fd.memmapFile.setMmapContextLocked(length, hostarch.MemoryTypeUncached)
	t.Cleanup(func() {
		fd.memmapFile.MmapFileRefs.Closer = &fd.memmapFile
		fd.memmapFile.MappableRelease()
	})
	return fd
}

// newFakeUVMFD wraps memfd in a uvmFD with cleanup registered.
func newFakeUVMFD(t *testing.T, memfd int) *uvmFD {
	t.Helper()
	fd := &uvmFD{}
	fd.memmapFile.SetFD(memfd)
	t.Cleanup(fd.memmapFile.MappableRelease)
	return fd
}

// assertPageFill verifies that the page at addr is filled with fill.
func assertPageFill(t *testing.T, ctx context.Context, m *mm.MemoryManager, addr hostarch.Addr, fill byte) {
	t.Helper()
	pageSize := int(hostarch.PageSize)
	want := bytes.Repeat([]byte{fill}, pageSize)
	got := make([]byte, pageSize)
	if _, err := m.CopyIn(ctx, addr, got, usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyIn(%#x) failed: %v", addr, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("page %#x mismatch: got %#x..., want %#x...", addr, got[:4], want[:4])
	}
}

// setupTestDeviceMM builds an MM with shared, clean private, and CoW device pages.
func setupTestDeviceMM(t *testing.T) *deviceMMEnv {
	t.Helper()
	registerFakeNvDevicePlatformOnce.Do(func() {
		state.Register((*fakeNvDevicePlatform)(nil))
	})
	pageSize := uint64(hostarch.PageSize)
	limitSet := limits.NewLimitSet()

	mf := newTestMemoryFile(t)
	mf.MarkSavable()
	ctx := context.WithValue(context.Background(), pgalloc.CtxMemoryFile, mf)
	ctx = context.WithValue(ctx, limits.CtxLimits, limitSet)

	memfd := createTestDeviceMemFD(t, int(pageSize), 0xaa /* fillByte */)
	mappable := newFakeFrontendFD(t, memfd, pageSize)

	m, err := mm.NewMemoryManager(&fakeNvDevicePlatform{}, mf)
	if err != nil {
		t.Fatalf("NewMemoryManager failed: %v", err)
	}
	t.Cleanup(func() { m.DecUsers(ctx) })
	if _, err := m.SetMmapLayout(&arch.Context64{}, limitSet); err != nil {
		t.Fatalf("SetMmapLayout failed: %v", err)
	}

	mapRegion := func(length uint64, private bool) hostarch.Addr {
		addr, err := m.MMap(ctx, memmap.MMapOpts{
			Length:                length,
			Mappable:              mappable,
			Private:               private,
			Perms:                 hostarch.ReadWrite,
			MaxPerms:              hostarch.AnyAccess,
			PlatformEffect:        memmap.PlatformEffectPopulate,
			RequirePlatformEffect: true,
		})
		if err != nil {
			t.Fatalf("MMap(private=%v) failed: %v", private, err)
		}
		return addr
	}

	sharedAddr := mapRegion(pageSize, false /* private */)
	// Map two separate one page private VMAs at offset 0 so CoW expansion on
	// cowAddr stays isolated from the clean private device page at privAddr.
	privAddr := mapRegion(pageSize, true /* private */)
	cowAddr := mapRegion(pageSize, true /* private */)
	assertPageFill(t, ctx, m, sharedAddr, 0xaa /* fill */)
	assertPageFill(t, ctx, m, privAddr, 0xaa /* fill */)

	wantCoW := bytes.Repeat([]byte{0xbb}, int(pageSize))
	if _, err := m.CopyOut(ctx, cowAddr, wantCoW, usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyOut CoW page failed: %v", err)
	}
	return &deviceMMEnv{
		ctx:        ctx,
		mf:         mf,
		m:          m,
		sharedAddr: sharedAddr,
		privAddr:   privAddr,
		cowAddr:    cowAddr,
	}
}

// saveInvalidatedMM invalidates unsavable PMAs and saves env.m to a buffer.
func saveInvalidatedMM(t *testing.T, env *deviceMMEnv) *bytes.Buffer {
	t.Helper()
	if err := env.m.InvalidateUnsavable(env.ctx); err != nil {
		t.Fatalf("InvalidateUnsavable failed: %v", err)
	}
	var buf bytes.Buffer
	if _, err := state.Save(env.ctx, &buf, env.m); err != nil {
		t.Fatalf("state.Save after InvalidateUnsavable failed: %v", err)
	}
	return &buf
}

// restoreTestMM loads env.mf and mmBuf into a fresh MemoryFile and MemoryManager.
func restoreTestMM(t *testing.T, env *deviceMMEnv, mmBuf *bytes.Buffer) (context.Context, *mm.MemoryManager) {
	t.Helper()
	var mfBuf bytes.Buffer
	if err := env.mf.SaveTo(env.ctx, &mfBuf, &pgalloc.SaveOpts{}); err != nil {
		t.Fatalf("MemoryFile.SaveTo failed: %v", err)
	}
	dstMF := newTestMemoryFile(t)
	if err := dstMF.LoadFrom(env.ctx, &mfBuf, &pgalloc.LoadOpts{}); err != nil {
		t.Fatalf("MemoryFile.LoadFrom failed: %v", err)
	}
	restoreCtx := context.WithValue(env.ctx, pgalloc.CtxMemoryFile, dstMF)
	restored := new(mm.MemoryManager)
	if _, err := state.Load(restoreCtx, mmBuf, restored); err != nil {
		t.Fatalf("state.Load failed: %v", err)
	}
	t.Cleanup(func() { restored.DecUsers(restoreCtx) })
	return restoreCtx, restored
}

// TestFrontendFDInvalidateAndSave checks invalidation drops PMAs before save.
func TestFrontendFDInvalidateAndSave(t *testing.T) {
	env := setupTestDeviceMM(t)

	// Drop device backed PMAs so state.Save succeeds while CoW stays intact.
	saveInvalidatedMM(t, env)
	assertPageFill(t, env.ctx, env.m, env.cowAddr, 0xbb /* fill */)
}

// TestUVMFDInvalidateAndFork checks live UVM rejects save and skips fork.
func TestUVMFDInvalidateAndFork(t *testing.T) {
	registerFakeNvDevicePlatformOnce.Do(func() {
		state.Register((*fakeNvDevicePlatform)(nil))
	})
	pageSize := uint64(hostarch.PageSize)
	limitSet := limits.NewLimitSet()

	mf := newTestMemoryFile(t)
	mf.MarkSavable()
	ctx := context.WithValue(context.Background(), pgalloc.CtxMemoryFile, mf)
	ctx = context.WithValue(ctx, limits.CtxLimits, limitSet)

	memfd := createTestDeviceMemFD(t, int(pageSize), 0xaa /* fillByte */)
	fd := newFakeUVMFD(t, memfd)
	fd.vfsfd.InitRefs()
	t.Cleanup(func() { fd.vfsfd.FileDescriptionRefs.DecRef(func() {}) })

	parentMM, err := mm.NewMemoryManager(&fakeNvDevicePlatform{}, mf)
	if err != nil {
		t.Fatalf("NewMemoryManager failed: %v", err)
	}
	t.Cleanup(func() { parentMM.DecUsers(ctx) })
	if _, err := parentMM.SetMmapLayout(&arch.Context64{}, limitSet); err != nil {
		t.Fatalf("SetMmapLayout failed: %v", err)
	}

	// ConfigureMMap sets DontFork and eager population matching Linux uvm_mmap.
	opts := memmap.MMapOpts{
		Length:   pageSize,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	}
	if err := fd.ConfigureMMap(ctx, &opts); err != nil {
		t.Fatalf("uvmFD.ConfigureMMap failed: %v", err)
	}
	fd.vfsfd.FileDescriptionRefs.DecRef(func() {})
	opts.MappingIdentity = nil
	if !opts.DontFork {
		t.Fatalf("uvmFD.ConfigureMMap DontFork = false, want true")
	}

	addr, err := parentMM.MMap(ctx, opts)
	if err != nil {
		t.Fatalf("MMap(uvmFD) failed: %v", err)
	}
	assertPageFill(t, ctx, parentMM, addr, 0xaa /* fill */)

	// Reject save while UVM is mapped and leave the live mapping intact.
	if err := parentMM.InvalidateUnsavable(ctx); err == nil {
		t.Fatalf("parentMM.InvalidateUnsavable() succeeded with live uvmFD, want error")
	}
	assertPageFill(t, ctx, parentMM, addr, 0xaa /* fill */)

	// Forked child omits the DontFork UVM VMA, so child save succeeds.
	childMM, err := parentMM.Fork(ctx)
	if err != nil {
		t.Fatalf("parentMM.Fork failed: %v", err)
	}
	t.Cleanup(func() { childMM.DecUsers(ctx) })
	if _, err := childMM.CopyIn(ctx, addr, make([]byte, 8), usermem.IOOpts{}); err != linuxerr.EFAULT {
		t.Errorf("childMM.CopyIn(uvmAddr) err = %v, want EFAULT", err)
	}
	if err := childMM.InvalidateUnsavable(ctx); err != nil {
		t.Fatalf("childMM.InvalidateUnsavable() failed: %v", err)
	}

	// Unmapping UVM in the parent allows parent save to succeed.
	if err := parentMM.MUnmap(ctx, addr, pageSize); err != nil {
		t.Fatalf("parentMM.MUnmap failed: %v", err)
	}
	if err := parentMM.InvalidateUnsavable(ctx); err != nil {
		t.Fatalf("parentMM.InvalidateUnsavable() after MUnmap failed: %v", err)
	}
}

// TestFrontendFDRestore checks restored CoW pages, EFAULT, and MUnmap.
func TestFrontendFDRestore(t *testing.T) {
	pageSize := uint64(hostarch.PageSize)
	env := setupTestDeviceMM(t)

	// Invalidate device PMAs, save MM state, and restore into a fresh MemoryFile.
	restoreCtx, restored := restoreTestMM(t, env, saveInvalidatedMM(t, env))

	// Verify restored CoW page survived and clean device pages fault after restore.
	assertPageFill(t, restoreCtx, restored, env.cowAddr, 0xbb /* fill */)
	if _, err := restored.CopyIn(restoreCtx, env.sharedAddr, make([]byte, 8), usermem.IOOpts{}); err != linuxerr.EFAULT {
		t.Errorf("CopyIn restored shared VMA err = %v, want EFAULT", err)
	}
	if _, err := restored.CopyIn(restoreCtx, env.privAddr, make([]byte, 8), usermem.IOOpts{}); err != linuxerr.EFAULT {
		t.Errorf("CopyIn restored clean private VMA err = %v, want EFAULT", err)
	}

	// Unmap restored VMAs to confirm frontendFD.mappings survived restore.
	if err := restored.MUnmap(restoreCtx, env.sharedAddr, pageSize); err != nil {
		t.Errorf("restored MUnmap(shared) failed: %v", err)
	}
	if err := restored.MUnmap(restoreCtx, env.privAddr, pageSize); err != nil {
		t.Errorf("restored MUnmap(private) failed: %v", err)
	}
	if err := restored.MUnmap(restoreCtx, env.cowAddr, pageSize); err != nil {
		t.Errorf("restored MUnmap(cow) failed: %v", err)
	}
}

// TestFrontendFDRmMemMappedRestore checks rmMemMapped persists across restore.
func TestFrontendFDRmMemMappedRestore(t *testing.T) {
	ctx := context.Background()
	fd := &frontendFD{}
	fd.memmapFile.setMmapContextLocked(uint64(hostarch.PageSize), hostarch.MemoryTypeUncached)

	// Save and reload frontendFD; mmapLength resets while rmMemMapped stays true.
	var buf bytes.Buffer
	if _, err := state.Save(ctx, &buf, fd); err != nil {
		t.Fatalf("state.Save(frontendFD) failed: %v", err)
	}
	restored := new(frontendFD)
	if _, err := state.Load(ctx, &buf, restored); err != nil {
		t.Fatalf("state.Load(frontendFD) failed: %v", err)
	}
	if restored.memmapFile.mmapLength != 0 {
		t.Errorf("restored mmapLength = %d, want 0", restored.memmapFile.mmapLength)
	}
	if !restored.memmapFile.rmMemMapped {
		t.Errorf("restored rmMemMapped = false, want true")
	}
}
