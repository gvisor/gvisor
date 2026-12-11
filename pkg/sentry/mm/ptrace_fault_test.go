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

package mm

import (
	"runtime"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/usermem"
)

type ptraceFaultMemoryManager struct {
	*MemoryManager
	ptraceAS platform.AddressSpace
}

func (mm *ptraceFaultMemoryManager) AddressSpace() platform.AddressSpace {
	return mm.ptraceAS
}

func TestPtraceColdWriteResolvesWritableBatch(t *testing.T) {
	cpuid.Initialize()
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)

	// Keep the code and data pages in one huge-page allocation window.
	mm.layout.BottomUpBase = mm.layout.BottomUpBase.MustHugeRoundUp()

	code, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:   pageSize,
		Private:  true,
		Perms:    hostarch.AnyAccess,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("map code page: %v", err)
	}

	const value = 42
	cpuArch := arch.AMD64
	writeStackByteThenSyscall := []byte{0xc6, 0x04, 0x24, value, 0x0f, 0x05}
	if runtime.GOARCH == "arm64" {
		cpuArch = arch.ARM64
		writeStackByteThenSyscall = []byte{0x40, 0x05, 0x80, 0x52, 0xe0, 0x03, 0x00, 0x39, 0x01, 0x00, 0x00, 0xd4}
	}
	if n, err := mm.CopyOut(ctx, code, writeStackByteThenSyscall, usermem.IOOpts{}); err != nil || n != len(writeStackByteThenSyscall) {
		t.Fatalf("write guest instructions: got (%d, %v)", n, err)
	}

	as := &faultMappingAddressSpace{AddressSpace: mm.as}
	mm.as = as

	dataLength := 3 * pageSize
	data, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:   dataLength,
		Private:  true,
		Perms:    hostarch.NoAccess,
		MaxPerms: hostarch.ReadWrite,
	})
	if err != nil {
		t.Fatalf("map data: %v", err)
	}

	regs := arch.New(cpuArch)
	regs.SetIP(uintptr(code))
	regs.SetStack(uintptr(data))
	execution := mm.p.NewContext(context.WithValue(ctx, cpuid.CtxFeatureSet, cpuid.HostFeatureSet()))
	defer execution.Release()
	memory := &ptraceFaultMemoryManager{MemoryManager: mm, ptraceAS: as.AddressSpace}
	captureCounter, ok := as.AddressSpace.(interface{ FaultCaptureCount() uint64 })
	if !ok {
		t.Fatalf("underlying address space %T does not implement FaultCaptureCount() uint64", as.AddressSpace)
	}
	capturesBefore := captureCounter.FaultCaptureCount()
	if err := mm.MProtect(data, dataLength, hostarch.ReadWrite, false); err != nil {
		t.Fatalf("MProtect data to ReadWrite: %v", err)
	}
	if len(as.mapped) != 0 {
		t.Fatalf("data mapped before first store: %v", as.mapped)
	}
	_, fault, err := execution.Switch(ctx, memory, regs, -1)
	if captures := captureCounter.FaultCaptureCount() - capturesBefore; captures != 0 {
		t.Errorf("first store entered host fault-frame capture %d times, want 0", captures)
	}
	if err != platform.ErrContextSignal || !fault.Resolved || fault.Hardware.Valid {
		t.Fatalf("first store returned (%+v, %v), want a resolved fault without a captured hardware frame", fault, err)
	}
	if len(as.mapped) != 1 || !as.mapped[0].Contains(data) || !as.mapped[0].Contains(data+pageSizeAddr) || !as.perms.SupersetOf(hostarch.ReadWrite) {
		t.Fatalf("mapped ranges %v with %v, want writable batch including %#x and %#x", as.mapped, as.perms, data, data+pageSizeAddr)
	}
	if _, fault, err := execution.Switch(ctx, memory, regs, -1); err != nil {
		t.Fatalf("resume returned (%+v, %v), want syscall without another fault", fault, err)
	}
	var got [1]byte
	if n, err := mm.CopyIn(ctx, data, got[:], usermem.IOOpts{}); err != nil || n != 1 || got[0] != value {
		t.Errorf("guest wrote %d: CopyIn = (%d, %v), want byte %d", got[0], n, err, value)
	}
}
