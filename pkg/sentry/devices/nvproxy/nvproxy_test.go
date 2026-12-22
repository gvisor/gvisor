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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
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

func supportedDriverVersionForTest(t *testing.T) nvconf.DriverVersion {
	t.Helper()
	Init()
	for v, abi := range abis {
		if abi.supported {
			return v
		}
	}
	t.Fatalf("no supported driver version found")
	return nvconf.DriverVersion{}
}

func TestRegisterAllowedRegularMinors(t *testing.T) {
	driverVersion := supportedDriverVersionForTest(t)
	imexSettings := &nvconf.HostSettings{
		ProcDriverNvidiaParams:       "ImexChannelCount: 4\n",
		HaveFabricIMEXManagement:     true,
		FabricIMEXManagementDevMinor: 1,
	}

	for _, tc := range []struct {
		name        string
		caps        nvconf.DriverCaps
		allowed     []uint32
		wantAllowed []uint32
		wantDenied  []uint32
		wantIMEX    bool
		wantErr     bool
	}{
		{
			name:        "empty_unfiltered_with_imex",
			caps:        nvconf.DefaultDriverCaps,
			allowed:     nil,
			wantAllowed: []uint32{0, 1, 15, nvgpu.NV_MINOR_DEVICE_NUMBER_REGULAR_MAX},
			wantIMEX:    true,
		},
		{
			name:        "subset_allows_profiling_and_rdma_and_disables_imex_channels",
			caps:        nvconf.AllContainerDriverCaps | nvconf.CapProfiling | nvconf.CapRDMA,
			allowed:     []uint32{15, 12, 14, 13},
			wantAllowed: []uint32{12, 13, 14, 15},
			wantDenied:  []uint32{0, 1, 11, 16, nvgpu.NV_MINOR_DEVICE_NUMBER_REGULAR_MAX},
			wantIMEX:    false,
		},
		{
			name:    "incompatible_with_fabric_imex_mgmt",
			caps:    nvconf.DefaultDriverCaps | nvconf.CapFabricIMEXManagement,
			allowed: []uint32{0},
			wantErr: true,
		},
		{
			name:    "duplicate_minor_rejected",
			caps:    nvconf.DefaultDriverCaps,
			allowed: []uint32{2, 5, 2},
			wantErr: true,
		},
		{
			name:    "out_of_range_minor_rejected",
			caps:    nvconf.DefaultDriverCaps,
			allowed: []uint32{nvgpu.NV_MINOR_DEVICE_NUMBER_REGULAR_MAX + 1},
			wantErr: true,
		},
		{
			name:    "control_minor_rejected",
			caps:    nvconf.DefaultDriverCaps,
			allowed: []uint32{nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE},
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := contexttest.Context(t)
			vfsObj := &vfs.VirtualFilesystem{}
			if err := vfsObj.Init(ctx); err != nil {
				t.Fatalf("vfsObj.Init() failed: %v", err)
			}
			defer vfsObj.Release(ctx)

			devInfo, err := Register(vfsObj, &Options{
				DriverVersion:        driverVersion,
				DriverCaps:           tc.caps,
				HostSettings:         imexSettings,
				AllowedRegularMinors: tc.allowed,
			})
			if (err != nil) != tc.wantErr {
				t.Fatalf("Register() error = %v, wantErr %t", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if gotIMEX := devInfo.CapsIMEXChannelsDevMajor != 0; gotIMEX != tc.wantIMEX {
				t.Errorf("CapsIMEXChannelsDevMajor = %d (enabled=%t), want %t", devInfo.CapsIMEXChannelsDevMajor, gotIMEX, tc.wantIMEX)
			}
			nvp := nvproxyFromVFS(vfsObj)
			for _, minor := range tc.wantAllowed {
				if !nvp.isRegularMinorAllowed(minor) {
					t.Errorf("minor %d disallowed, want allowed", minor)
				}
			}
			for _, minor := range tc.wantDenied {
				if nvp.isRegularMinorAllowed(minor) {
					t.Errorf("minor %d allowed, want disallowed", minor)
				}
				if fd, err := vfsObj.OpenDeviceSpecialFile(ctx, nil, nil, vfs.CharDevice, nvgpu.NV_MAJOR_DEVICE_NUMBER, minor, &vfs.OpenOptions{}); err != linuxerr.ENXIO {
					if fd != nil {
						fd.DecRef(ctx)
					}
					t.Errorf("OpenDeviceSpecialFile(195, %d) = (%v, %v), want (nil, ENXIO)", minor, fd, err)
				}
			}
		})
	}
}

func TestAllowedRegularMinorsDeviceRemapping(t *testing.T) {
	ctx := contexttest.Context(t)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("vfsObj.Init() failed: %v", err)
	}
	defer vfsObj.Release(ctx)

	if _, err := Register(vfsObj, &Options{
		DriverVersion:        supportedDriverVersionForTest(t),
		DriverCaps:           nvconf.DefaultDriverCaps,
		HostSettings:         &nvconf.HostSettings{},
		AllowedRegularMinors: []uint32{0, 1},
	}); err != nil {
		t.Fatalf("Register() failed: %v", err)
	}
	nvp := nvproxyFromVFS(vfsObj)

	dr, err := MakeDeviceRemapping(
		[]DeviceRemapID{{Minor: 0, PCIVendorID: 0x10de, PCIDeviceID: 0x20b0}, {Minor: 1, PCIVendorID: 0x10de, PCIDeviceID: 0x20b0}},
		[]DeviceRemapID{{Minor: 4, PCIVendorID: 0x10de, PCIDeviceID: 0x20b0}, {Minor: 5, PCIVendorID: 0x10de, PCIDeviceID: 0x20b0}},
	)
	if err != nil {
		t.Fatalf("MakeDeviceRemapping() failed: %v", err)
	}
	nvp.remapAllowedRegularMinors(dr)

	if !nvp.matchesAllowedRegularMinors([]uint32{5, 4}) || !nvp.matchesAllowedRegularMinors([]uint32{4, 5, 4}) {
		t.Fatalf("remapped minors = %v, want {4, 5}", nvp.allowedRegularMinors)
	}
	if nvp.matchesAllowedRegularMinors([]uint32{0, 1}) || nvp.matchesAllowedRegularMinors([]uint32{4, 4}) || nvp.matchesAllowedRegularMinors(nil) {
		t.Fatalf("matchesAllowedRegularMinors accepted mismatched set for %v", nvp.allowedRegularMinors)
	}
	// Stale pre-remap minor 0 must fail closed with ENXIO on open.
	if fd, err := vfsObj.OpenDeviceSpecialFile(ctx, nil, nil, vfs.CharDevice, nvgpu.NV_MAJOR_DEVICE_NUMBER, 0, &vfs.OpenOptions{}); err != linuxerr.ENXIO {
		if fd != nil {
			fd.DecRef(ctx)
		}
		t.Errorf("OpenDeviceSpecialFile(195, 0) after remap = (%v, %v), want (nil, ENXIO)", fd, err)
	}
}

func TestGPUFilteringHelpers(t *testing.T) {
	// Simulate a 16-GPU host and a 4-GPU sandbox allowed minors {4, 5, 6, 7}.
	var hostInfos []nvgpu.IoctlCardInfo
	for m := range uint32(16) {
		hostInfos = append(hostInfos, nvgpu.IoctlCardInfo{Valid: 1, GPUID: 0x100 + m, MinorNumber: m})
	}
	hostInfos = append(hostInfos, nvgpu.IoctlCardInfo{Valid: 0, GPUID: 0x999, MinorNumber: 4})
	filtered, allowedIDs := filterCardInfos(hostInfos, map[uint32]bool{4: true, 5: true, 6: true, 7: true})
	wantIDs := []uint32{0x104, 0x105, 0x106, 0x107}
	if len(filtered) != 4 || !slices.Equal(allowedIDs, wantIDs) {
		t.Fatalf("filterCardInfos = (%d infos, %#x), want (4, %#x)", len(filtered), allowedIDs, wantIDs)
	}

	// GET_PROBED_IDS compaction for both 256B and 384B (per-slot flags) layouts.
	for _, size := range []int{256, 384} {
		buf := make([]byte, size)
		for i := range 32 {
			id := uint32(nvgpu.NV0000_CTRL_GPU_INVALID_ID)
			if i < 16 {
				id = 0x100 + uint32(i)
			}
			hostarch.ByteOrder.PutUint32(buf[i*4:(i+1)*4], id)
			hostarch.ByteOrder.PutUint32(buf[128+i*4:128+(i+1)*4], id)
			if size == 384 {
				hostarch.ByteOrder.PutUint32(buf[256+i*4:256+(i+1)*4], 0xf000+uint32(i))
			}
		}
		filterProbedGPUIDsBytes(buf, allowedIDs)
		for i := range 32 {
			want := uint32(nvgpu.NV0000_CTRL_GPU_INVALID_ID)
			var wantFlag uint32
			if i < 4 {
				want = wantIDs[i]
				wantFlag = 0xf004 + uint32(i)
			}
			if got := hostarch.ByteOrder.Uint32(buf[i*4 : (i+1)*4]); got != want {
				t.Fatalf("size=%d probed[%d] = %#x, want %#x", size, i, got, want)
			}
			if size == 384 {
				if got := hostarch.ByteOrder.Uint32(buf[256+i*4 : 256+(i+1)*4]); got != wantFlag {
					t.Fatalf("probed flag[%d] = %#x, want %#x", i, got, wantFlag)
				}
			}
		}
	}

	// ATTACH_IDS / DETACH_IDS wildcard and disallowed / zero-ID handling.
	rewritten, badID, ok := rewriteAttachGPUIDs([]uint32{nvgpu.NV0000_CTRL_GPU_ATTACH_ALL_PROBED_IDS, nvgpu.NV0000_CTRL_GPU_INVALID_ID}, allowedIDs)
	if !ok || badID != 0 || !slices.Equal(rewritten[:4], wantIDs) || rewritten[4] != nvgpu.NV0000_CTRL_GPU_INVALID_ID {
		t.Fatalf("rewriteAttachGPUIDs(ALL) = (%#x, %#x, %t)", rewritten[:5], badID, ok)
	}
	if _, badID, ok := rewriteAttachGPUIDs([]uint32{0x104, nvgpu.NV0000_CTRL_GPU_ATTACH_ALL_PROBED_IDS}, allowedIDs); ok || badID != nvgpu.NV0000_CTRL_GPU_ATTACH_ALL_PROBED_IDS {
		t.Fatalf("rewriteAttachGPUIDs(non-index-0 ALL) = (bad=%#x, ok=%t), want (ALL, false)", badID, ok)
	}
	if _, badID, ok := rewriteAttachGPUIDs([]uint32{0x104, 0x108, nvgpu.NV0000_CTRL_GPU_INVALID_ID}, allowedIDs); ok || badID != 0x108 {
		t.Fatalf("rewriteAttachGPUIDs(disallowed) = (bad=%#x, ok=%t), want (0x108, false)", badID, ok)
	}
	if _, badID, ok := rewriteAttachGPUIDs([]uint32{0, nvgpu.NV0000_CTRL_GPU_INVALID_ID}, allowedIDs); ok || badID != 0 {
		t.Fatalf("rewriteAttachGPUIDs(zero) = (bad=%#x, ok=%t), want (0, false)", badID, ok)
	}

	var detachBuf [nvgpu.NV0000_CTRL_GPU_MAX_ATTACHED_GPUS * 4]byte
	hostarch.ByteOrder.PutUint32(detachBuf[0:4], nvgpu.NV0000_CTRL_GPU_DETACH_ALL_ATTACHED_IDS)
	if !validateDetachGPUIDBytes(detachBuf[:], allowedIDs) {
		t.Errorf("validateDetachGPUIDBytes(DETACH_ALL) = false, want true")
	}
	hostarch.ByteOrder.PutUint32(detachBuf[0:4], 0x105)
	hostarch.ByteOrder.PutUint32(detachBuf[4:8], nvgpu.NV0000_CTRL_GPU_INVALID_ID)
	if !validateDetachGPUIDBytes(detachBuf[:], allowedIDs) {
		t.Errorf("validateDetachGPUIDBytes(allowed) = false, want true")
	}
	hostarch.ByteOrder.PutUint32(detachBuf[4:8], 0x100)
	hostarch.ByteOrder.PutUint32(detachBuf[8:12], nvgpu.NV0000_CTRL_GPU_INVALID_ID)
	if validateDetachGPUIDBytes(detachBuf[:], allowedIDs) {
		t.Errorf("validateDetachGPUIDBytes(disallowed) = true, want false")
	}

	// Active device IDs and memory-accounting limits.
	activeBuf := make([]byte, 4+3*nv0000CtrlGPUActiveElemBytes)
	hostarch.ByteOrder.PutUint32(activeBuf[0:4], 3)
	hostarch.ByteOrder.PutUint32(activeBuf[4:8], 0x101)
	hostarch.ByteOrder.PutUint32(activeBuf[16:20], 0x105)
	hostarch.ByteOrder.PutUint32(activeBuf[28:32], 0x106)
	filterActiveDeviceIDsBytes(activeBuf, allowedIDs)
	if got := hostarch.ByteOrder.Uint32(activeBuf[0:4]); got != 2 {
		t.Fatalf("active count = %d, want 2", got)
	}
	if hostarch.ByteOrder.Uint32(activeBuf[4:8]) != 0x105 || hostarch.ByteOrder.Uint32(activeBuf[16:20]) != 0x106 {
		t.Errorf("unexpected filtered active IDs")
	}

	var memacct nvgpu.NV0000_CTRL_OS_UNIX_MEMACCT_GET_LIMITS_PARAMS
	memacct.Count = 3
	memacct.Limits[0].GpuID = 0x100
	memacct.Limits[1].GpuID = 0x104
	memacct.Limits[2].GpuID = 0x107
	if status := filterMemacctLimits(&memacct, allowedIDs, nvconf.NewDriverVersion(615, 71, 9)); status != nvgpu.NV_OK || memacct.Count != 2 || memacct.Limits[0].GpuID != 0x104 || memacct.Limits[1].GpuID != 0x107 {
		t.Errorf("unexpected filtered memacct limits: status=%#x count=%d", status, memacct.Count)
	}
	// When filtering removes every entry, R610 keeps NV_OK while R615.71.09+ and
	// R620 return NV_ERR_NOT_SUPPORTED (with hidden entries cleared).
	for _, tc := range []struct {
		version    nvconf.DriverVersion
		wantStatus uint32
	}{
		{nvconf.NewDriverVersion(610, 57, 4), nvgpu.NV_OK},
		{nvconf.NewDriverVersion(615, 71, 9), nvgpu.NV_ERR_NOT_SUPPORTED},
		{nvconf.NewDriverVersion(620, 70, 6), nvgpu.NV_ERR_NOT_SUPPORTED},
	} {
		onlyHidden := nvgpu.NV0000_CTRL_OS_UNIX_MEMACCT_GET_LIMITS_PARAMS{Count: 1}
		onlyHidden.Limits[0].GpuID = 0x100
		onlyHidden.Limits[0].Hard = 1 << 30
		if got := filterMemacctLimits(&onlyHidden, allowedIDs, tc.version); got != tc.wantStatus || onlyHidden.Count != 0 || onlyHidden.Limits[0].GpuID != 0 || onlyHidden.Limits[0].Hard != 0 {
			t.Errorf("filterMemacctLimits(%v) = %#x (count=%d, entry0=%+v), want %#x (empty)", tc.version, got, onlyHidden.Count, onlyHidden.Limits[0], tc.wantStatus)
		}
	}

	// UUID-info finalization restores input bytes and returns
	// NV_ERR_OBJECT_NOT_FOUND for disallowed GPUs before any guest CopyOut.
	var origUUIDInfo, uuidInfo [nv0000CtrlGPUUUIDInfoSize]byte
	origUUIDInfo[0] = 0x5a
	uuidInfo = origUUIDInfo
	hostarch.ByteOrder.PutUint32(uuidInfo[nv0000CtrlGPUUUIDInfoGPUIDOffset:nv0000CtrlGPUUUIDInfoGPUIDOffset+4], 0x100)
	if got := finalizeGPUUUIDInfo(nvgpu.NV_OK, uuidInfo[:], origUUIDInfo[:], allowedIDs); got != nvgpu.NV_ERR_OBJECT_NOT_FOUND || uuidInfo != origUUIDInfo {
		t.Errorf("finalizeGPUUUIDInfo(disallowed) = %#x (restored=%t), want NV_ERR_OBJECT_NOT_FOUND", got, uuidInfo == origUUIDInfo)
	}
	hostarch.ByteOrder.PutUint32(uuidInfo[nv0000CtrlGPUUUIDInfoGPUIDOffset:nv0000CtrlGPUUUIDInfoGPUIDOffset+4], 0x105)
	if got := finalizeGPUUUIDInfo(nvgpu.NV_OK, uuidInfo[:], origUUIDInfo[:], allowedIDs); got != nvgpu.NV_OK || hostarch.ByteOrder.Uint32(uuidInfo[nv0000CtrlGPUUUIDInfoGPUIDOffset:nv0000CtrlGPUUUIDInfoGPUIDOffset+4]) != 0x105 {
		t.Errorf("finalizeGPUUUIDInfo(allowed) = %#x, want NV_OK", got)
	}
}

func TestProbeAllowedGPUUUID(t *testing.T) {
	uuidA := nvgpu.NvUUID{0xa}
	uuidB := nvgpu.NvUUID{0xb}
	uuidC := nvgpu.NvUUID{0xc}
	uuidDisallowed := nvgpu.NvUUID{0xff}

	// Warm match on GPU A must succeed without attaching cold GPU B or broken GPU C.
	var pinned []uint32
	resolved, matched := probeAllowedGPUUUID(
		uuidA,
		[]uint32{0x101, 0x102, 0x103},
		func(gpuID uint32) (nvgpu.NvUUID, uint32, error) {
			switch gpuID {
			case 0x101:
				return uuidA, nvgpu.NV_OK, nil
			default:
				return nvgpu.NvUUID{}, nvgpu.NV_ERR_OBJECT_NOT_FOUND, nil
			}
		},
		func(gpuID uint32, fn func() error) error {
			pinned = append(pinned, gpuID)
			return errors.New("unexpected cold attach")
		},
	)
	if !matched || len(pinned) != 0 || resolved[0x101] != uuidA {
		t.Fatalf("warm match = (matched=%t, pinned=%#x, resolved=%v), want (true, [], {0x101: uuidA})", matched, pinned, resolved)
	}

	// Cold match on GPU C must succeed even when cold GPU B fails to attach, and
	// must stop before attaching trailing cold GPU D.
	pinned = nil
	attached := map[uint32]bool{}
	query := func(gpuID uint32) (nvgpu.NvUUID, uint32, error) {
		if gpuID == 0x101 {
			return uuidA, nvgpu.NV_OK, nil
		}
		if !attached[gpuID] {
			return nvgpu.NvUUID{}, nvgpu.NV_ERR_OBJECT_NOT_FOUND, nil
		}
		if gpuID == 0x103 {
			return uuidC, nvgpu.NV_OK, nil
		}
		return nvgpu.NvUUID{}, nvgpu.NV_ERR_NOT_SUPPORTED, nil
	}
	pin := func(gpuID uint32, fn func() error) error {
		pinned = append(pinned, gpuID)
		if gpuID == 0x102 {
			return linuxerr.EIO
		}
		attached[gpuID] = true
		defer delete(attached, gpuID)
		return fn()
	}
	resolved, matched = probeAllowedGPUUUID(uuidC, []uint32{0x101, 0x102, 0x103, 0x104}, query, pin)
	if !matched || !slices.Equal(pinned, []uint32{0x102, 0x103}) || resolved[0x101] != uuidA || resolved[0x103] != uuidC {
		t.Fatalf("cold match after sibling failure = (matched=%t, pinned=%#x, resolved=%v)", matched, pinned, resolved)
	}

	// Unmatched UUID (including a disallowed or broken GPU) must fail closed
	// while still returning healthy resolved entries for caching.
	resolved, matched = probeAllowedGPUUUID(uuidDisallowed, []uint32{0x101, 0x102}, query, pin)
	if matched || resolved[0x101] != uuidA {
		t.Fatalf("disallowed match = (matched=%t, resolved=%v), want (false, {0x101: uuidA})", matched, resolved)
	}
	if _, cachedBroken := resolved[0x102]; cachedBroken {
		t.Fatalf("failed GPU 0x102 must not be cached: %v", resolved)
	}
	if _, matched = probeAllowedGPUUUID(uuidB, []uint32{0x101, 0x102}, query, pin); matched {
		t.Fatalf("broken GPU matched without resolving its UUID")
	}
}
