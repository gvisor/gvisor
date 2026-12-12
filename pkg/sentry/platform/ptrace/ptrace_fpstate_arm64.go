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

package ptrace

import (
	"encoding/binary"

	"gvisor.dev/gvisor/pkg/sentry/arch/fpu"
)

// Host and canonical floating point layouts on arm64.
//
// The host NT_PRFPREG register set (Linux struct user_fpsimd_state) stores
// V0..V31@0, FPSR@512, FPCR@516. The sentry's canonical fpu.State layout is
// the ring0 in-memory layout (pkg/ring0/lib_arm64.s SaveFloatingPoint):
// FPSR@0, FPCR@8, V0..V31@16, with FPSR and FPCR each occupying an 8-byte
// slot. The translations below run in place; scalars are saved first so the
// overlapping moves are safe.
const (
	hostFPSIMDOffV    = 0
	hostFPSIMDOffFPSR = 512
	hostFPSIMDOffFPCR = 516
)

// hostToCanonicalFPState converts state from the host NT_PRFPREG layout to
// the canonical layout, in place.
func hostToCanonicalFPState(state *fpu.State) {
	s := *state
	fpsr := binary.LittleEndian.Uint32(s[hostFPSIMDOffFPSR:])
	fpcr := binary.LittleEndian.Uint32(s[hostFPSIMDOffFPCR:])
	copy(s[16:], s[:512])
	binary.LittleEndian.PutUint64(s[0:], uint64(fpsr))
	binary.LittleEndian.PutUint64(s[8:], uint64(fpcr))
}

// canonicalToHostFPState converts state from the canonical layout to the host
// NT_PRFPREG layout, in place.
func canonicalToHostFPState(state *fpu.State) {
	s := *state
	fpsr := binary.LittleEndian.Uint32(s[0:])
	fpcr := binary.LittleEndian.Uint32(s[8:])
	copy(s, s[16:528])
	binary.LittleEndian.PutUint32(s[hostFPSIMDOffFPSR:], fpsr)
	binary.LittleEndian.PutUint32(s[hostFPSIMDOffFPCR:], fpcr)
	binary.LittleEndian.PutUint64(s[520:], 0)
}
