// Copyright 2020 The gVisor Authors.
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

//go:build (amd64 || 386) && !false
// +build amd64 386
// +build !false

package arch

import (
	"context"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch/fpu"
)

// State contains the common architecture bits for X86 (the build tag of this
// file ensures it's only built on x86).
//
// +stateify savable
type State struct {
	// The system registers.
	Regs Registers

	// Our floating point state.
	fpState fpu.State `state:"wait"`

	// pendingFaultAccess is the access type of the fault that the next
	// SignalSetup reports. The kernel sets it immediately before
	// SignalSetup for the delivered signal, and SignalSetup consumes it.
	// It is transient state and is excluded from checkpoints (`nosave`).
	pendingFaultAccess hostarch.AccessType `state:"nosave"`

	// pendingFaultPresent reports whether a PMA already covered the pending
	// fault's page. Transient like pendingFaultAccess.
	pendingFaultPresent bool `state:"nosave"`

	// lastFaultTrapno and lastFaultErr retain the last delivered fault's
	// trap number and error code, like Linux's thread.trap_nr/error_code.
	// They are updated only when delivering a fault-generated
	// SIGSEGV/SIGBUS and are preserved across non-fault signals.
	lastFaultTrapno uint64
	lastFaultErr    uint64
}

// afterLoad is invoked by stateify.
func (s *State) afterLoad(context.Context) {
	s.afterLoadFPState()
}
