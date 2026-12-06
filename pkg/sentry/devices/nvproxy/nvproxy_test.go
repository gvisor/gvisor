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
	"fmt"
	"slices"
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

// testContext uses the current global logger because context.Background()
// caches that logger on first use and would not see a log target that a test
// sets later. contexttest.Context sets up much more than these tests need.
type testContext struct {
	context.Context
	logger log.Logger
}

func newTestContext() context.Context {
	return testContext{Context: context.Background(), logger: log.Log()}
}

func (ctx testContext) Debugf(format string, v ...any) {
	ctx.logger.Debugf(format, v...)
}

func (ctx testContext) Infof(format string, v ...any) {
	ctx.logger.Infof(format, v...)
}

func (ctx testContext) Warningf(format string, v ...any) {
	ctx.logger.Warningf(format, v...)
}

func (ctx testContext) IsLogging(level log.Level) bool {
	return ctx.logger.IsLogging(level)
}

func usedCapSets(nvp *nvproxy) []nvconf.DriverCaps {
	var used []nvconf.DriverCaps
	for capSet := nvconf.DriverCaps(0); capSet <= nvconf.ValidCapabilities; capSet++ {
		if nvp.capSetUsed(capSet) {
			used = append(used, capSet)
		}
	}
	return used
}

func newTestFrontendIoctlState(nvp *nvproxy) *frontendIoctlState {
	return &frontendIoctlState{
		ctx: newTestContext(),
		fd:  &frontendFD{dev: &frontendDevice{nvp: nvp}},
	}
}

func TestMarkCapSetUsed(t *testing.T) {
	// ValidCapabilities+1 maps to the same index and bit as zero after masking.
	zeroIndex, zeroBit := capSetUsedIndex(0)
	maskedIndex, maskedBit := capSetUsedIndex(nvconf.ValidCapabilities + 1)
	if maskedIndex != zeroIndex || maskedBit != zeroBit {
		t.Errorf("capSetUsedIndex(ValidCapabilities+1) = (%d, %#x), want capSetUsedIndex(0) = (%d, %#x)", maskedIndex, maskedBit, zeroIndex, zeroBit)
	}

	var nvp nvproxy
	for _, capSet := range []nvconf.DriverCaps{
		0,
		nvconf.CapCompute,
		nvconf.CapGraphics | nvconf.CapVideo,
		nvconf.DriverCaps(63),
		nvconf.DriverCaps(64),
		nvconf.ValidCapabilities,
	} {
		if nvp.capSetUsed(capSet) {
			t.Errorf("capSetUsed(%v) before marking = true, want false", capSet)
		}
		if !nvp.markCapSetUsed(capSet) {
			t.Errorf("first markCapSetUsed(%v) = false, want true", capSet)
		}
		if !nvp.capSetUsed(capSet) {
			t.Errorf("capSetUsed(%v) after marking = false, want true", capSet)
		}
		if nvp.markCapSetUsed(capSet) {
			t.Errorf("second markCapSetUsed(%v) = true, want false", capSet)
		}
		if !nvp.capSetUsed(capSet) {
			t.Errorf("capSetUsed(%v) after second marking = false, want true", capSet)
		}
	}
}

func TestMarkCapSetUsedConcurrent(t *testing.T) {
	var nvp nvproxy
	const goroutines = 100
	var firstUses atomic.Uint32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if nvp.markCapSetUsed(nvconf.CapCompute) {
				firstUses.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := firstUses.Load(); got != 1 {
		t.Errorf("markCapSetUsed returned true %d times, want 1", got)
	}
}

func TestMarkCapSetUsedConcurrentSameWord(t *testing.T) {
	capSets := []nvconf.DriverCaps{
		nvconf.CapCompute,
		nvconf.CapDisplay,
		nvconf.CapCompute | nvconf.CapDisplay,
		nvconf.CapGraphics,
		nvconf.CapNGX,
		nvconf.CapGraphics | nvconf.CapNGX,
		nvconf.CapUtility,
		nvconf.CapVideo,
		nvconf.CapUtility | nvconf.CapVideo,
	}
	const iterations = 100
	for range iterations {
		var nvp nvproxy
		var wg sync.WaitGroup
		start := make(chan struct{})
		for _, capSet := range capSets {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if !nvp.markCapSetUsed(capSet) {
					t.Errorf("markCapSetUsed(%v) = false, want true", capSet)
				}
			}()
		}
		close(start)
		wg.Wait()
		if got := usedCapSets(&nvp); !slices.Equal(got, capSets) {
			t.Errorf("usedCapSets() = %v, want %v", got, capSets)
		}
		if t.Failed() {
			return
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

func TestHandlerCapSetsValid(t *testing.T) {
	Init()
	checkCapSet := func(version nvconf.DriverVersion, mapName string, key any, capSet nvconf.DriverCaps) {
		if capSet == 0 || capSet&^nvconf.ValidCapabilities != 0 {
			t.Errorf("driver %v %s handler %v has capability set %#x (%v), want a nonzero subset of %#x", version, mapName, key, uint16(capSet), capSet, uint16(nvconf.ValidCapabilities))
		}
	}
	for version, abiEntry := range abis {
		abi := abiEntry.cons()
		for key, h := range abi.frontendIoctl {
			checkCapSet(version, "frontendIoctl", key, h.capSet)
		}
		for key, h := range abi.uvmIoctl {
			checkCapSet(version, "uvmIoctl", key, h.capSet)
		}
		for key, h := range abi.controlCmd {
			checkCapSet(version, "controlCmd", key, h.capSet)
		}
		for key, h := range abi.allocationClass {
			checkCapSet(version, "allocationClass", key, h.capSet)
		}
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

type capturingEmitter struct {
	mu sync.Mutex

	// +checklocks:mu
	msgs []string
}

func (e *capturingEmitter) Emit(_ int, _ log.Level, _ time.Time, format string, v ...any) {
	msg := fmt.Sprintf(format, v...)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.msgs = append(e.msgs, msg)
}

func (e *capturingEmitter) messages() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.msgs)
}

// captureLogs changes the global log target and level. Tests that use it must
// not run in parallel with other tests.
func captureLogs(t *testing.T) *capturingEmitter {
	t.Helper()
	oldEmitter := log.Log().Emitter
	oldLevel := log.Warning
	switch {
	case log.Log().IsLogging(log.Debug):
		oldLevel = log.Debug
	case log.Log().IsLogging(log.Info):
		oldLevel = log.Info
	}
	t.Cleanup(func() {
		log.SetTarget(oldEmitter)
		log.SetLevel(oldLevel)
	})
	emitter := &capturingEmitter{}
	log.SetTarget(emitter)
	log.SetLevel(log.Info)
	return emitter
}

func TestNoteCapSetUseLogsOnce(t *testing.T) {
	emitter := captureLogs(t)

	nvp := &nvproxy{capsEnabled: nvconf.CapCompute}
	fi := newTestFrontendIoctlState(nvp)
	fi.nr = 0x2a
	h := feHandler(func(*frontendIoctlState) (uintptr, error) {
		return 0, nil
	}, nvconf.CapCompute)
	for range 2 {
		if _, err := h.handle(fi); err != nil {
			t.Fatalf("valid handle failed: %v", err)
		}
	}
	messages := emitter.messages()
	if got := len(messages); got != 1 {
		t.Fatalf("captured %d messages, want 1: %q", got, messages)
	}
	rejectedNVP := &nvproxy{capsEnabled: nvconf.CapUtility}
	rejectedFI := newTestFrontendIoctlState(rejectedNVP)
	rejectedFI.nr = 0x2a
	if _, err := h.handle(rejectedFI); err != &errMissingCapability {
		t.Errorf("rejected handle returned err=%v, want %v", err, &errMissingCapability)
	}
	if got := emitter.messages(); len(got) != 1 {
		t.Errorf("rejected handle left %d captured messages, want 1: %q", len(got), got)
	}
}

func TestNoteCapSetUseLogLabels(t *testing.T) {
	for _, test := range []struct {
		name    string
		wantLog string
		handle  func(*nvproxy) error
	}{
		{
			name:    "frontend",
			wantLog: "frontend ioctl 0x2a",
			handle: func(nvp *nvproxy) error {
				fi := newTestFrontendIoctlState(nvp)
				fi.nr = 0x2a
				h := feHandler(func(*frontendIoctlState) (uintptr, error) {
					return 0, nil
				}, nvconf.CapCompute)
				_, err := h.handle(fi)
				return err
			},
		},
		{
			name:    "control command",
			wantLog: "control command 0x20801802",
			handle: func(nvp *nvproxy) error {
				fi := newTestFrontendIoctlState(nvp)
				params := &nvgpu.NVOS54_PARAMETERS{Cmd: 0x20801802}
				h := ctrlHandler(func(*frontendIoctlState, *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
					return 0, nil
				}, nvconf.CapCompute)
				_, err := h.handle(fi, params)
				return err
			},
		},
		{
			name:    "allocation class",
			wantLog: "allocation class 0xc86f",
			handle: func(nvp *nvproxy) error {
				fi := newTestFrontendIoctlState(nvp)
				ioctlParams := &nvgpu.NVOS64_PARAMETERS{HClass: 0xc86f}
				h := allocHandler(func(*frontendIoctlState, *nvgpu.NVOS64_PARAMETERS, bool) (uintptr, error) {
					return 0, nil
				}, nvconf.CapCompute)
				_, err := h.handle(fi, ioctlParams, true)
				return err
			},
		},
		{
			name:    "uvm",
			wantLog: "uvm ioctl 0x4b",
			handle: func(nvp *nvproxy) error {
				ui := &uvmIoctlState{ctx: newTestContext(), nvp: nvp, cmd: 0x4b}
				h := uvmHandler(func(*uvmIoctlState) (uintptr, error) {
					return 0, nil
				}, nvconf.CapCompute)
				_, err := h.handle(ui)
				return err
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			emitter := captureLogs(t)
			nvp := &nvproxy{capsEnabled: nvconf.CapCompute}
			if err := test.handle(nvp); err != nil {
				t.Fatalf("valid handle failed: %v", err)
			}
			messages := emitter.messages()
			if got := len(messages); got != 1 {
				t.Fatalf("captured %d messages, want 1: %q", got, messages)
			}
			if msg := messages[0]; !strings.Contains(msg, "[compute]") || !strings.Contains(msg, test.wantLog) {
				t.Errorf("captured message %q, want [compute] and %q", msg, test.wantLog)
			}
		})
	}
}

func TestNoteCapSetUseLogsDistinctSets(t *testing.T) {
	emitter := captureLogs(t)
	nvp := &nvproxy{capsEnabled: nvconf.CapCompute | nvconf.CapVideo}
	fi := newTestFrontendIoctlState(nvp)
	handler := func(capSet nvconf.DriverCaps) frontendIoctlHandler {
		return feHandler(func(*frontendIoctlState) (uintptr, error) {
			return 0, nil
		}, capSet)
	}
	for i, h := range []frontendIoctlHandler{
		handler(nvconf.CapCompute),
		handler(nvconf.CapVideo),
		handler(nvconf.CapGraphics | nvconf.CapVideo),
		handler(nvconf.CapCompute),
	} {
		if _, err := h.handle(fi); err != nil {
			t.Fatalf("handle %d failed: %v", i, err)
		}
	}
	messages := emitter.messages()
	wantCapabilities := []string{"[compute]", "[video]", "[graphics,video]"}
	if got := len(messages); got != len(wantCapabilities) {
		t.Fatalf("captured %d messages, want %d: %q", got, len(wantCapabilities), messages)
	}
	for i, want := range wantCapabilities {
		if !strings.Contains(messages[i], want) {
			t.Errorf("captured message %d = %q, want capability %q", i, messages[i], want)
		}
	}
}

func TestNoteCapSetOpen(t *testing.T) {
	emitter := captureLogs(t)
	var nvp nvproxy
	for range 2 {
		nvp.noteCapSetOpen(newTestContext(), nvconf.CapFabricIMEXManagement, "nvidia-caps/nvidia-cap1")
	}
	if got, want := usedCapSets(&nvp), []nvconf.DriverCaps{nvconf.CapFabricIMEXManagement}; !slices.Equal(got, want) {
		t.Errorf("usedCapSets() = %v, want %v", got, want)
	}
	messages := emitter.messages()
	if got := len(messages); got != 1 {
		t.Fatalf("captured %d messages, want 1: %q", got, messages)
	}
	if msg := messages[0]; !strings.Contains(msg, "open of nvidia-caps/nvidia-cap1") || !strings.Contains(msg, "fabric-imex-mgmt") {
		t.Errorf("captured message %q, want device path and capability", msg)
	}
}

var errTestHandler = errors.New("test handler error")

type testHandlerMode int

const (
	testHandlerValid testHandlerMode = iota
	testHandlerUndefined
	testHandlerFails
)

// testHandler tests an ioctl handler type with one nvproxy per case.
func testHandler[Handler, Input any](
	t *testing.T,
	handleFn func(Handler, Input) (uintptr, error),
	newHandler func(capSet nvconf.DriverCaps, mode testHandlerMode) Handler,
	newInput func(*nvproxy) Input,
) {
	t.Helper()
	for _, test := range []struct {
		name          string
		handlerCapSet nvconf.DriverCaps
		mode          testHandlerMode
		nvp           *nvproxy
		wantResult    uintptr
		wantUsed      []nvconf.DriverCaps
		wantErr       error
	}{
		{
			name:          "valid",
			handlerCapSet: nvconf.CapCompute,
			nvp:           &nvproxy{capsEnabled: nvconf.CapCompute},
			wantResult:    42,
			wantUsed:      []nvconf.DriverCaps{nvconf.CapCompute},
		},
		{
			name:          "undefined handler",
			handlerCapSet: nvconf.CapCompute,
			mode:          testHandlerUndefined,
			nvp:           &nvproxy{capsEnabled: nvconf.CapCompute},
			wantErr:       &errUndefinedHandler,
		},
		{
			name:          "missing capability",
			handlerCapSet: nvconf.CapCompute,
			nvp:           &nvproxy{capsEnabled: nvconf.CapUtility},
			wantErr:       &errMissingCapability,
		},
		{
			name:          "multi-capability handler",
			handlerCapSet: nvconf.CapGraphics | nvconf.CapVideo,
			nvp:           &nvproxy{capsEnabled: nvconf.CapVideo},
			wantResult:    42,
			wantUsed:      []nvconf.DriverCaps{nvconf.CapGraphics | nvconf.CapVideo},
		},
		{
			name:          "multi-capability rejected",
			handlerCapSet: nvconf.CapGraphics | nvconf.CapVideo,
			nvp:           &nvproxy{capsEnabled: nvconf.CapCompute},
			wantErr:       &errMissingCapability,
		},
		{
			name:          "handler error still marks",
			handlerCapSet: nvconf.CapCompute,
			mode:          testHandlerFails,
			nvp:           &nvproxy{capsEnabled: nvconf.CapCompute},
			wantUsed:      []nvconf.DriverCaps{nvconf.CapCompute},
			wantErr:       errTestHandler,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			captureLogs(t)
			handler := newHandler(test.handlerCapSet, test.mode)
			input := newInput(test.nvp)
			got, err := handleFn(handler, input)
			if err != test.wantErr {
				t.Errorf("handle returned err=%v, want %v", err, test.wantErr)
			}
			if got != test.wantResult {
				t.Errorf("handle returned got=%v, want %v", got, test.wantResult)
			}
			if got := usedCapSets(test.nvp); !slices.Equal(got, test.wantUsed) {
				t.Errorf("usedCapSets() = %v, want %v", got, test.wantUsed)
			}
		})
	}
}

func TestHandlers(t *testing.T) {
	t.Run("frontend", func(t *testing.T) {
		testHandler(
			t,
			func(handler frontendIoctlHandler, fi *frontendIoctlState) (uintptr, error) {
				return handler.handle(fi)
			},
			func(capSet nvconf.DriverCaps, mode testHandlerMode) frontendIoctlHandler {
				if mode == testHandlerUndefined {
					return feHandler(nil, capSet)
				}
				return feHandler(func(*frontendIoctlState) (uintptr, error) {
					if mode == testHandlerFails {
						return 0, errTestHandler
					}
					return 42, nil
				}, capSet)
			},
			func(nvp *nvproxy) *frontendIoctlState {
				return newTestFrontendIoctlState(nvp)
			},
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
			func(capSet nvconf.DriverCaps, mode testHandlerMode) controlCmdHandler {
				if mode == testHandlerUndefined {
					return ctrlHandler(nil, capSet)
				}
				return ctrlHandler(func(*frontendIoctlState, *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
					if mode == testHandlerFails {
						return 0, errTestHandler
					}
					return 42, nil
				}, capSet)
			},
			func(nvp *nvproxy) controlCmdInput {
				return controlCmdInput{
					fi:     newTestFrontendIoctlState(nvp),
					params: &nvgpu.NVOS54_PARAMETERS{},
				}
			},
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
			func(capSet nvconf.DriverCaps, mode testHandlerMode) allocationClassHandler {
				if mode == testHandlerUndefined {
					return allocHandler(nil, capSet)
				}
				return allocHandler(func(*frontendIoctlState, *nvgpu.NVOS64_PARAMETERS, bool) (uintptr, error) {
					if mode == testHandlerFails {
						return 0, errTestHandler
					}
					return 42, nil
				}, capSet)
			},
			func(nvp *nvproxy) allocClassInput {
				return allocClassInput{
					fi:          newTestFrontendIoctlState(nvp),
					ioctlParams: &nvgpu.NVOS64_PARAMETERS{},
				}
			},
		)
	})
	t.Run("uvm", func(t *testing.T) {
		testHandler(
			t,
			func(handler uvmIoctlHandler, ui *uvmIoctlState) (uintptr, error) {
				return handler.handle(ui)
			},
			func(capSet nvconf.DriverCaps, mode testHandlerMode) uvmIoctlHandler {
				if mode == testHandlerUndefined {
					return uvmHandler(nil, capSet)
				}
				return uvmHandler(func(*uvmIoctlState) (uintptr, error) {
					if mode == testHandlerFails {
						return 0, errTestHandler
					}
					return 42, nil
				}, capSet)
			},
			func(nvp *nvproxy) *uvmIoctlState {
				return &uvmIoctlState{ctx: newTestContext(), nvp: nvp}
			},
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
	nvp := &nvproxy{capsEnabled: nvconf.CapCompute}
	fi := newTestFrontendIoctlState(nvp)
	h := feHandler(func(*frontendIoctlState) (uintptr, error) {
		return 0, nil
	}, nvconf.CapCompute)
	if _, err := h.handle(fi); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	var handleErrors atomic.Uint64
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := h.handle(fi); err != nil {
				handleErrors.Add(1)
			}
		}
	})
	if got := handleErrors.Load(); got != 0 {
		b.Fatalf("h.handle failed %d times", got)
	}
}
