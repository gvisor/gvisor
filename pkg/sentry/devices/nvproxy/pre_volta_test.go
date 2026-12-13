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
	"testing"

	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
)

// cuInit on Pascal GPUs issues the control and UVM calls; without them it
// fails with CUDA_ERROR_INVALID_VALUE. cuCtxCreate then allocates the Pascal
// channel, copy and compute classes.
func TestPreVoltaInitCalls(t *testing.T) {
	Init()
	n := 0
	ForEachSupportDriver(func(v nvconf.DriverVersion, _ Checksums) {
		n++
		_, uvm, ctrl, alloc, ok := SupportedIoctlsNumbers(v)
		if !ok {
			t.Fatalf("%v: no ABI", v)
		}
		info, ok := SupportedIoctls(v)
		if !ok {
			t.Fatalf("%v: no ABI info", v)
		}
		// The driver removed UVM system-wide atomics in 595.44.02.
		wantAtomics := nvconf.NewDriverVersion(595, 44, 2).IsGreaterThan(v)
		for _, ioc := range []uint32{nvgpu.UVM_ENABLE_SYSTEM_WIDE_ATOMICS, nvgpu.UVM_DISABLE_SYSTEM_WIDE_ATOMICS} {
			_, hasHandler := uvm[ioc]
			_, hasInfo := info.UvmInfos[ioc]
			if hasHandler != wantAtomics || hasInfo != wantAtomics {
				t.Errorf("%v: UVM ioctl %d: handler %v, info %v, want %v", v, ioc, hasHandler, hasInfo, wantAtomics)
			}
		}
		for _, c := range []nvgpu.ClassID{nvgpu.PASCAL_CHANNEL_GPFIFO_A, nvgpu.PASCAL_DMA_COPY_A, nvgpu.PASCAL_DMA_COPY_B, nvgpu.PASCAL_COMPUTE_A, nvgpu.PASCAL_COMPUTE_B} {
			if _, ok := alloc[uint32(c)]; !ok {
				t.Errorf("%v: class %#x has no handler", v, c)
			}
			if _, ok := info.AllocationInfos[c]; !ok {
				t.Errorf("%v: class %#x has no info", v, c)
			}
		}
		cmd := uint32(nvgpu.NV90E6_CTRL_CMD_MASTER_GET_ERROR_INTR_OFFSET_MASK)
		if _, ok := ctrl[cmd]; !ok {
			t.Errorf("%v: control %#x has no handler", v, cmd)
		}
		if _, ok := info.ControlInfos[cmd]; !ok {
			t.Errorf("%v: control %#x has no info", v, cmd)
		}
	})
	if n == 0 {
		t.Fatal("no supported drivers")
	}
}

// The driver's structs: NvProcessorUuid (16 bytes) then NV_STATUS.
func TestSystemWideAtomicsParamsSize(t *testing.T) {
	if got := (&nvgpu.UVM_ENABLE_SYSTEM_WIDE_ATOMICS_PARAMS{}).SizeBytes(); got != 20 {
		t.Errorf("UVM_ENABLE_SYSTEM_WIDE_ATOMICS_PARAMS: %d bytes, want 20", got)
	}
	if got := (&nvgpu.UVM_DISABLE_SYSTEM_WIDE_ATOMICS_PARAMS{}).SizeBytes(); got != 20 {
		t.Errorf("UVM_DISABLE_SYSTEM_WIDE_ATOMICS_PARAMS: %d bytes, want 20", got)
	}
}

func TestSystemWideAtomicsSeccomp(t *testing.T) {
	allowed := map[uint32]bool{}
	for _, r := range uvmIoctlFilters(compUtil) {
		if pa, ok := r.(seccomp.PerArg); ok {
			if eq, ok := pa[1].(seccomp.EqualTo); ok {
				allowed[uint32(eq)] = true
			}
		}
	}
	for _, ioc := range []uint32{nvgpu.UVM_ENABLE_SYSTEM_WIDE_ATOMICS, nvgpu.UVM_DISABLE_SYSTEM_WIDE_ATOMICS} {
		if !allowed[ioc] {
			t.Errorf("UVM ioctl %d not allowed by seccomp", ioc)
		}
	}
}
