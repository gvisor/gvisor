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

//go:build arm64
// +build arm64

package systrap

import "encoding/binary"

// Host and canonical floating point layouts on arm64.
//
// The stub thread copies the host signal frame's fpsimd body (struct
// fpsimd_context after its 8-byte header) into shared memory: FPSR@0,
// FPCR@4, V0..V31@8. The sentry's canonical fpu.State layout is the ring0
// in-memory layout (pkg/ring0/lib_arm64.s SaveFloatingPoint): FPSR@0,
// FPCR@8, V0..V31@16, with FPSR and FPCR each occupying an 8-byte slot.
const (
	hostFPSIMDOffFPSR = 0
	hostFPSIMDOffFPCR = 4
	hostFPSIMDOffV    = 8
)

// copyFPStateFromHost translates the stub thread's fpsimd body layout in src
// into the canonical fpu.State layout in dst.
//
// Preconditions: len(dst) >= 528, len(src) >= 520.
func copyFPStateFromHost(dst, src []byte) {
	binary.LittleEndian.PutUint64(dst[0:], uint64(binary.LittleEndian.Uint32(src[hostFPSIMDOffFPSR:])))
	binary.LittleEndian.PutUint64(dst[8:], uint64(binary.LittleEndian.Uint32(src[hostFPSIMDOffFPCR:])))
	copy(dst[16:], src[hostFPSIMDOffV:])
}

// copyFPStateToHost translates the canonical fpu.State layout in src into the
// stub thread's fpsimd body layout in dst.
//
// Preconditions: len(dst) >= 520, len(src) >= 528.
func copyFPStateToHost(dst, src []byte) {
	binary.LittleEndian.PutUint32(dst[hostFPSIMDOffFPSR:], binary.LittleEndian.Uint32(src[0:]))
	binary.LittleEndian.PutUint32(dst[hostFPSIMDOffFPCR:], binary.LittleEndian.Uint32(src[8:]))
	copy(dst[hostFPSIMDOffV:], src[16:])
}
