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
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

func addTestClient(nvp *nvproxy, fd *frontendFD, h nvgpu.Handle) *rootClient {
	c := &rootClient{
		resources: make(map[nvgpu.Handle]*object),
		params:    capturedRmAllocParams{fd: fd},
	}
	c.objsMu.Lock()
	nvp.objAdd(context.Background(), c, h, nvgpu.NV01_ROOT_NON_PRIV, c, nvgpu.Handle{Val: nvgpu.NV01_NULL_OBJECT})
	nvp.clientsMu.Lock()
	nvp.clients[h] = c
	if fd.clients == nil {
		fd.clients = make(map[*rootClient]struct{})
	}
	fd.clients[c] = struct{}{}
	nvp.clientsMu.Unlock()
	c.objsMu.Unlock()
	return c
}

func TestClientOwnershipAndLifetime(t *testing.T) {
	ctx := context.Background()
	h1 := nvgpu.Handle{Val: 0xc1d00001}
	h2 := nvgpu.Handle{Val: 0xc1d00002}
	h3 := nvgpu.Handle{Val: 0xc1d00003}
	other := nvgpu.Handle{Val: 0xc1d000ff}
	nullH := nvgpu.Handle{Val: nvgpu.NV01_NULL_OBJECT}

	nvp := &nvproxy{clients: make(map[nvgpu.Handle]*rootClient)}
	fd := &frontendFD{}
	c1 := addTestClient(nvp, fd, h1)
	addTestClient(nvp, fd, h2)
	addTestClient(nvp, fd, h3)

	if nvp.hasClient(nullH) || nvp.hasClient(other) || !nvp.hasClient(h1) {
		t.Fatalf("unexpected hasClient result")
	}
	if !nvp.hasOptionalClient(nullH) || !nvp.hasOptionalClient(h1) || nvp.hasOptionalClient(other) {
		t.Fatalf("unexpected hasOptionalClient result")
	}

	// Single, duplicate, out-of-order, and >4-handle useClients calls succeed.
	for _, handles := range [][]nvgpu.Handle{
		{h1},
		{h2, h1, h2},
		{h3, h1, h2, h3, h1},
	} {
		unlock, ok := nvp.useClients(handles...)
		if !ok {
			t.Fatalf("useClients(%v) = false, want true", handles)
		}
		unlock()
	}
	// Null or unowned handles fail without leaking locks.
	for _, handles := range [][]nvgpu.Handle{
		{nullH},
		{other},
		{h1, nullH},
		{h1, other},
		{other, h1},
	} {
		if _, ok := nvp.useClients(handles...); ok {
			t.Fatalf("useClients(%v) = true, want false", handles)
		}
	}

	// getClientWithExtraUsed supports null, self, and lower/higher secondary
	// clients, and rejects unknown secondary clients.
	if c, unlock := nvp.getClientWithExtraUsed(ctx, h2, nullH, h2, h3, h1); c != nvp.clients[h2] {
		t.Fatalf("getClientWithExtraUsed valid = %v, want %v", c, nvp.clients[h2])
	} else {
		unlock()
	}
	if c, _ := nvp.getClientWithExtraUsed(ctx, h2, other); c != nil {
		t.Fatalf("getClientWithExtraUsed with unowned secondary succeeded")
	}

	// Explicit teardown (NV_ESC_RM_FREE of a root client) waits for in-flight
	// useClients readers before freeing the client.
	unlockH1, ok := nvp.useClients(h1)
	if !ok {
		t.Fatalf("useClients(h1) failed")
	}
	var readerDone atomic.Bool
	teardownDone := make(chan struct{})
	go func() {
		client, unlock := nvp.getClientForTeardown(ctx, h1)
		if client == nil {
			t.Errorf("getClientForTeardown(h1) = nil")
			close(teardownDone)
			return
		}
		if !readerDone.Load() {
			t.Errorf("getClientForTeardown acquired lock before in-flight reader finished")
		}
		nvp.objFree(ctx, client, h1)
		unlock()
		close(teardownDone)
	}()
	time.Sleep(5 * time.Millisecond)
	readerDone.Store(true)
	unlockH1()
	<-teardownDone
	if _, ok := nvp.useClients(h1); ok {
		t.Fatalf("useClients(h1) succeeded after teardown")
	}

	// Final frontendFD close waits for in-flight multi-client readers before
	// closing the host FD and tolerates an already-freed client (c1) in the set.
	unlockMulti, ok := nvp.useClients(h3, h2)
	if !ok {
		t.Fatalf("useClients(h3, h2) failed")
	}
	var multiDone atomic.Bool
	closeDone := make(chan struct{})
	closeSet := map[*rootClient]struct{}{c1: {}, nvp.clients[h2]: {}, nvp.clients[h3]: {}}
	go func() {
		closeFrontendClients(nvp, closeSet, func() {
			if !multiDone.Load() {
				t.Errorf("closeHostFD ran before in-flight multi-client reader finished")
			}
		})
		close(closeDone)
	}()
	time.Sleep(5 * time.Millisecond)
	multiDone.Store(true)
	unlockMulti()
	<-closeDone
	if _, ok := nvp.useClients(h2); ok {
		t.Fatalf("useClients(h2) succeeded after closeFrontendClients")
	}
	if _, ok := nvp.useClients(h3); ok {
		t.Fatalf("useClients(h3) succeeded after closeFrontendClients")
	}

	// If RM reuses a freed handle for a concurrent allocation before the old
	// rootClient finishes Release (via explicit free or final FD close), freeing
	// the old rootClient must not evict the new registration from nvp.clients.
	oldExplicit := addTestClient(nvp, fd, h1)
	oldExplicitForFree, unlockOld := nvp.getClientForTeardown(ctx, h1)
	if oldExplicitForFree != oldExplicit {
		t.Fatalf("getClientForTeardown(h1) = %v, want %v", oldExplicitForFree, oldExplicit)
	}
	replacedCh := make(chan *rootClient, 1)
	go func() {
		replacedCh <- addTestClient(nvp, fd, h1)
	}()
	newAfterExplicit := <-replacedCh
	nvp.objFree(ctx, oldExplicitForFree, h1)
	unlockOld()
	if got, unlock := nvp.getClientWithLock(ctx, h1); got != newAfterExplicit {
		t.Fatalf("after explicit-free handle reuse: getClientWithLock(h1) = %v, want %v", got, newAfterExplicit)
	} else {
		unlock()
	}

	closeFD := &frontendFD{}
	oldClose := newAfterExplicit
	// Move oldClose to closeFD to simulate final close racing with reuse on fd.
	nvp.clientsMu.Lock()
	delete(fd.clients, oldClose)
	oldClose.params.fd = closeFD
	closeSetReuse := map[*rootClient]struct{}{oldClose: {}}
	nvp.clientsMu.Unlock()
	var newAfterClose *rootClient
	closeFrontendClients(nvp, closeSetReuse, func() {
		newAfterClose = addTestClient(nvp, fd, h1)
	})
	if got, unlock := nvp.getClientWithLock(ctx, h1); got != newAfterClose {
		t.Fatalf("after FD-close handle reuse: getClientWithLock(h1) = %v, want %v", got, newAfterClose)
	} else {
		unlock()
	}
	if c, unlock := nvp.getClientForTeardown(ctx, h1); c != nil {
		nvp.objFree(ctx, c, h1)
		unlock()
	}

	// Concurrent multi-client locking in opposite handle orders + teardown must
	// never deadlock or race.
	for range 32 {
		roundFD := &frontendFD{}
		addTestClient(nvp, roundFD, h1)
		addTestClient(nvp, roundFD, h2)
		nvp.clientsMu.Lock()
		fdClients := roundFD.clients
		roundFD.clients = nil
		nvp.clientsMu.Unlock()

		var wg sync.WaitGroup
		wg.Add(5)
		go func() {
			defer wg.Done()
			if unlock, ok := nvp.useClients(h1, h2); ok {
				unlock()
			}
		}()
		go func() {
			defer wg.Done()
			if unlock, ok := nvp.useClients(h2, h1); ok {
				unlock()
			}
		}()
		go func() {
			defer wg.Done()
			if c, unlock := nvp.getClientWithExtraUsed(ctx, h2, h1); c != nil {
				unlock()
			}
		}()
		go func() {
			defer wg.Done()
			if c, unlock := nvp.getClientForTeardown(ctx, h1); c != nil {
				nvp.objFree(ctx, c, h1)
				unlock()
			}
		}()
		go func() {
			defer wg.Done()
			closeFrontendClients(nvp, fdClients, func() {})
		}()
		wg.Wait()
	}
}

func TestSharePolicyClientValidation(t *testing.T) {
	owned1 := nvgpu.Handle{Val: 0xc1d00001}
	owned2 := nvgpu.Handle{Val: 0xc1d00002}
	other := nvgpu.Handle{Val: 0xc1d00099}

	nvp := &nvproxy{clients: make(map[nvgpu.Handle]*rootClient)}
	fd := &frontendFD{}
	addTestClient(nvp, fd, owned1)
	addTestClient(nvp, fd, owned2)

	for _, tc := range []struct {
		name   string
		policy nvgpu.RS_SHARE_POLICY
		wantOK bool
	}{
		{
			name:   "client_policy_owned_target",
			policy: nvgpu.RS_SHARE_POLICY{Type: nvgpu.RS_SHARE_TYPE_CLIENT, Target: owned2.Val},
			wantOK: true,
		},
		{
			name:   "client_policy_self_target",
			policy: nvgpu.RS_SHARE_POLICY{Type: nvgpu.RS_SHARE_TYPE_CLIENT, Target: owned1.Val},
			wantOK: true,
		},
		{
			name:   "client_policy_unowned_target",
			policy: nvgpu.RS_SHARE_POLICY{Type: nvgpu.RS_SHARE_TYPE_CLIENT, Target: other.Val},
			wantOK: false,
		},
		{
			name:   "client_policy_null_target",
			policy: nvgpu.RS_SHARE_POLICY{Type: nvgpu.RS_SHARE_TYPE_CLIENT, Target: nvgpu.NV01_NULL_OBJECT},
			wantOK: false,
		},
		{
			name:   "non_client_policy_ignores_target",
			policy: nvgpu.RS_SHARE_POLICY{Type: 4 /* RS_SHARE_TYPE_PID */, Target: other.Val},
			wantOK: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handles := append([]nvgpu.Handle{owned1}, sharePolicyExtraClients(tc.policy)...)
			unlock, ok := nvp.useClients(handles...)
			if ok != tc.wantOK {
				t.Fatalf("useClients(%v) = %t, want %t", handles, ok, tc.wantOK)
			}
			if ok {
				unlock()
			}
		})
	}
}
