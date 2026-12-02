// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build amd64
// +build amd64

package arch

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch/fpu"
)

func TestRecordPageFault(t *testing.T) {
	const addr = hostarch.Addr(0x1000)
	tests := []struct {
		name           string
		platformTrapno uint64
		platformErr    uint64
		at             hostarch.AccessType
		wantErr        uint64
	}{
		{
			name:           "platform present write",
			platformTrapno: linux.X86_TRAP_PF,
			platformErr:    linux.X86_PF_USER | linux.X86_PF_WRITE | linux.X86_PF_PROT,
			at:             hostarch.Write,
			wantErr:        linux.X86_PF_USER | linux.X86_PF_WRITE | linux.X86_PF_PROT,
		},
		{
			name:           "platform instruction fetch",
			platformTrapno: linux.X86_TRAP_PF,
			platformErr:    linux.X86_PF_USER | linux.X86_PF_INSTR,
			at:             hostarch.Execute,
			wantErr:        linux.X86_PF_USER | linux.X86_PF_INSTR,
		},
		{
			name:    "fallback write",
			at:      hostarch.Write,
			wantErr: linux.X86_PF_USER | linux.X86_PF_WRITE,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var c Context64
			c.SetPlatformTrap(test.platformTrapno, test.platformErr)
			c.RecordPageFault(test.at, addr)
			if c.faultTrapno != linux.X86_TRAP_PF || c.faultErr != test.wantErr {
				t.Fatalf("fault metadata = (%d, %#x), want (%d, %#x)", c.faultTrapno, c.faultErr, linux.X86_TRAP_PF, test.wantErr)
			}
			if c.faultAddr != uint64(addr) {
				t.Fatalf("fault address = %#x, want %#x", c.faultAddr, uint64(addr))
			}
		})
	}
}

func TestInstructionFetchNeedsReadFault(t *testing.T) {
	tests := []struct {
		name           string
		platformTrapno uint64
		platformErr    uint64
		want           bool
	}{
		{name: "not present", platformTrapno: linux.X86_TRAP_PF, platformErr: linux.X86_PF_USER | linux.X86_PF_INSTR, want: true},
		{name: "present", platformTrapno: linux.X86_TRAP_PF, platformErr: linux.X86_PF_USER | linux.X86_PF_INSTR | linux.X86_PF_PROT, want: false},
		{name: "not a page fault", platformTrapno: linux.X86_TRAP_GP, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var c Context64
			c.SetPlatformTrap(test.platformTrapno, test.platformErr)
			if got := c.InstructionFetchNeedsReadFault(); got != test.want {
				t.Fatalf("InstructionFetchNeedsReadFault() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestRecordBusTrap(t *testing.T) {
	tests := []struct {
		name           string
		platformTrapno uint64
		platformErr    uint64
		code           int32
		wantTrapno     uint64
		wantErr        uint64
		wantAddr       uint64
	}{
		{name: "platform alignment check", platformTrapno: linux.X86_TRAP_AC, code: 1, wantTrapno: linux.X86_TRAP_AC, wantAddr: 0x1000},
		{name: "platform stack fault", platformTrapno: 12, platformErr: 3, wantTrapno: 12, wantErr: 3, wantAddr: 0x1000},
		{name: "platform unavailable", platformErr: 99, code: 1, wantTrapno: linux.X86_TRAP_AC, wantAddr: 0x1000},
		{name: "platform direct page fault", platformTrapno: linux.X86_TRAP_PF, platformErr: linux.X86_PF_USER, code: 2, wantTrapno: linux.X86_TRAP_PF, wantErr: linux.X86_PF_USER, wantAddr: 0x2000},
		{name: "NMI fallback", platformTrapno: linux.X86_TRAP_NMI, code: 1, wantAddr: 0x2000},
		{name: "fallback direct page fault", code: 2, wantTrapno: linux.X86_TRAP_AC, wantAddr: 0x2000},
		{name: "fallback alignment check", code: 1, wantTrapno: linux.X86_TRAP_AC, wantAddr: 0x1000},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var c Context64
			c.faultTrapno, c.faultErr, c.faultAddr = linux.X86_TRAP_PF, 6, 0x1000
			c.SetPlatformTrap(test.platformTrapno, test.platformErr)
			c.RecordBusTrap(0x2000, test.code)
			if c.faultTrapno != test.wantTrapno || c.faultErr != test.wantErr {
				t.Fatalf("fault metadata = (%d, %#x), want (%d, %#x)", c.faultTrapno, c.faultErr, test.wantTrapno, test.wantErr)
			}
			if c.faultAddr != test.wantAddr {
				t.Fatalf("fault address = %#x, want %#x", c.faultAddr, test.wantAddr)
			}
		})
	}
}

func TestFaultMetadataFork(t *testing.T) {
	cpuid.Initialize()
	c := Context64{State: State{
		fpState:     fpu.NewState(),
		faultTrapno: linux.X86_TRAP_PF,
		faultErr:    linux.X86_PF_USER | linux.X86_PF_WRITE,
		faultAddr:   0x1000,
	}}
	got := c.Fork()
	if got.faultTrapno != c.faultTrapno || got.faultErr != c.faultErr || got.faultAddr != c.faultAddr {
		t.Fatalf("forked fault metadata = (%d, %#x, %#x), want (%d, %#x, %#x)", got.faultTrapno, got.faultErr, got.faultAddr, c.faultTrapno, c.faultErr, c.faultAddr)
	}
}
