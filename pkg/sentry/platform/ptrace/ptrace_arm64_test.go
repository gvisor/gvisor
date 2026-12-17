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

package ptrace

import (
	"testing"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/limits"
)

func TestPtraceVA52GuestLayout(t *testing.T) {
	ls := limits.NewLimitSet()
	var ac arch.Context64
	before, err := ac.NewMmapLayout(1<<16, 1<<53, ls)
	if err != nil {
		t.Fatal(err)
	}
	defer arch.ConfigureAddressSpace(uintptr(before.MaxAddr))
	defer hostarch.SetPageShiftForTesting(14)()
	oldStubStart := stubStart
	defer func() { stubStart = oldStubStart }()

	configureAddressSpace(1 << 52)
	var p PTrace
	limit := p.MaxUserAddress() - hostarch.Addr(hostarch.PageSize)
	layout, err := ac.NewMmapLayout(1<<16, limit, ls)
	if err != nil {
		t.Fatal(err)
	}
	if layout.MaxAddr != limit || layout.MaxAddr <= 1<<49 {
		t.Errorf("guest limit %#x, want ptrace limit %#x covering address %#x", layout.MaxAddr, limit, 1<<49)
	}
	if pie := ac.PIELoadAddress(layout); pie >= 1<<47 {
		t.Errorf("PIE address %#x outside 47-bit window", pie)
	}
}
