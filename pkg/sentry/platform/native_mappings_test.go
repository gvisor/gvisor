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

package platform

import (
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

type wholeDeviceMapping struct{ memmap.File }

func (wholeDeviceMapping) DataFD(fr memmap.FileRange) (int, error) { return 7, nil }

func (wholeDeviceMapping) RequiresWholeASMapping() {}

func TestNativeMappingsRestoresWholeDeviceMapping(t *testing.T) {
	pageSize := uint64(hostarch.PageSize)
	addr := hostarch.Addr(4 * pageSize)
	whole := memmap.FileRange{End: 3 * pageSize}
	var m NativeMappings
	maps := 0
	call := func(sysno uintptr, args ...arch.SyscallArgument) (uintptr, error) {
		switch sysno {
		case unix.SYS_MMAP:
			if args[0].Value != uintptr(addr) || args[1].Value != uintptr(whole.Length()) || args[5].Value != 0 {
				return 0, unix.EINVAL
			}
			maps++
			return uintptr(addr), nil
		case unix.SYS_MUNMAP, unix.SYS_MPROTECT:
			return 0, nil
		default:
			t.Fatalf("unexpected native mapping syscall: %d", sysno)
			return 0, unix.ENOSYS
		}
	}
	file := wholeDeviceMapping{}
	if err := m.MapFile(call, addr, file, whole, hostarch.Read, false); err != nil {
		t.Fatalf("initial device map: %v", err)
	}
	if err := m.Unmap(call, addr+hostarch.Addr(pageSize), pageSize); err != nil {
		t.Fatalf("discarding middle page: %v", err)
	}
	if err := m.MapFile(call, addr, file, whole, hostarch.Read, false); err != nil {
		t.Fatalf("refault must map the whole device including the discarded page: %v", err)
	}
	if maps != 2 {
		t.Fatalf("device mmap count = %d, want initial map and one remap", maps)
	}
	if err := m.MapFile(call, addr, file, whole, hostarch.ReadWrite, false); err != nil {
		t.Fatalf("changing protection on the intact device mapping: %v", err)
	}
	if maps != 2 {
		t.Errorf("device mmap count after protection change = %d, want 2", maps)
	}
}
