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

package sysmsg

import (
	"gvisor.dev/gvisor/pkg/hostarch"
)

// LINT.IfChange

// threadMemLayout describes the per-thread memory layout. See the diagram in
// sysmsg.go.
type threadMemLayout struct {
	memSize                  uintptr
	guardSize                uintptr
	privateStackOffset       uintptr
	privateStackSize         uintptr
	sharedStackSize          uintptr
	sharedStackOffset        uintptr
	msgOffsetFromSharedStack uintptr
}

// hostThreadMemLayout keeps the Msg in the last page of the shared stack.
// Unsupported page sizes are rejected before the Sentry starts.
func hostThreadMemLayout() threadMemLayout {
	switch page := hostarch.PageSize; page {
	case 4 << 10:
		return threadMemLayout{
			memSize:                  8 * page,
			guardSize:                page,
			privateStackOffset:       page,
			privateStackSize:         2 * page,
			sharedStackSize:          4 * page,
			sharedStackOffset:        4 * page,
			msgOffsetFromSharedStack: 3 * page,
		}
	case 16 << 10, 64 << 10:
		return threadMemLayout{
			memSize:                  5 * page,
			guardSize:                page,
			privateStackOffset:       page,
			privateStackSize:         page,
			sharedStackSize:          2 * page,
			sharedStackOffset:        3 * page,
			msgOffsetFromSharedStack: page,
		}
	default:
		return threadMemLayout{}
	}
}

// layout is the per-thread memory layout for the host page size. The Sentry
// passes it to the stub, see initStubArchGlobals.
var layout = hostThreadMemLayout()

// Per-thread memory layout. See the diagram in sysmsg.go.
var (
	// PerThreadMemSize is the size of a per-thread memory region (32KB with
	// 4K pages, 80KB with 16K pages, 320KB with 64K pages).
	PerThreadMemSize = layout.memSize
	// GuardSize is the size of an unmapped region before the signal stack (one
	// page).
	GuardSize                   = layout.guardSize
	PerThreadPrivateStackOffset = layout.privateStackOffset
	PerThreadPrivateStackSize   = layout.privateStackSize
	// PerThreadSharedStackSize is the size of a per-thread stack region,
	// including the stack and the sysmsg (16KB with 4K pages, 32KB with 16K
	// pages, 128KB with 64K pages).
	PerThreadSharedStackSize   = layout.sharedStackSize
	PerThreadSharedStackOffset = layout.sharedStackOffset

	// MsgOffsetFromSharedStack is the offset of the Msg structure on
	// the thread stack.
	MsgOffsetFromSharedStack = layout.msgOffsetFromSharedStack

	// SpinningQueueMemSize is the size of a spinning queue memory region.
	SpinningQueueMemSize = uintptr(hostarch.PageSize)
)

// LINT.ThenChange(sysmsg.h)
