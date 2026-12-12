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

package pagetables

import "testing"

// TestArm64LimitPCID verifies the constant PCID limit without executing
// MRS, so it does not depend on EL0 ID-register emulation.
func TestArm64LimitPCID(t *testing.T) {
	if got, want := limitPCID, 255; got != want {
		t.Errorf("limitPCID = %d, want %d", got, want)
	}
}

func TestNewPCIDsArm64Bounds(t *testing.T) {
	tests := []struct {
		start   uint16
		size    uint16
		wantNil bool
	}{
		// The KVM platform's PCID pool.
		{start: 2, size: 128},
		{start: 2, size: 253},
		{start: 1, size: 254},
		// The pool includes ID 256, which exceeds limitPCID.
		{start: 2, size: 255, wantNil: true},
	}
	for _, test := range tests {
		p := NewPCIDs(test.start, test.size)
		if gotNil := p == nil; gotNil != test.wantNil {
			t.Errorf("NewPCIDs(%d, %d) = nil: %t, want %t",
				test.start, test.size, gotNil, test.wantNil)
		}
	}
}
