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

package vfio

import (
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/fdnotifier"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm"
)

type orderingCheckFile struct {
	memmap.File
	hostFD            int32
	unpinCalled       bool
	hostFDOpenAtUnpin bool
}

func (f *orderingCheckFile) DecRef(fr memmap.FileRange) {
	f.unpinCalled = true
	_, err := unix.FcntlInt(uintptr(f.hostFD), unix.F_GETFD, 0)
	f.hostFDOpenAtUnpin = (err == nil)
}

func TestReleaseClosesHostFDBeforeUnpin(t *testing.T) {
	ctx := context.Background()
	memFD, err := memutil.CreateMemFD("vfio-release-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}

	dev := &vfioDevice{tpuproxy: &tpuproxy{}}
	fd := &vfioFD{
		hostFD: int32(memFD),
		device: dev,
	}
	if err := fdnotifier.AddFD(int32(memFD), &fd.queue); err != nil {
		unix.Close(memFD)
		t.Fatalf("fdnotifier.AddFD: %v", err)
	}
	fd.memmapFile.SetFD(memFD)
	dev.tpuproxy.trackFD(fd)

	tracker := &orderingCheckFile{hostFD: int32(memFD)}
	fd.mu.Lock()
	fd.devAddrSet.InsertRange(
		DevAddrRange{Start: 0x1000, End: 0x2000},
		mm.PinnedRange{
			Source: hostarch.AddrRange{Start: 0x1000, End: 0x2000},
			File:   tracker,
			Offset: 0,
		},
	)
	fd.mu.Unlock()

	fd.Release(ctx)

	if !tracker.unpinCalled {
		t.Fatalf("expected mm.Unpin (DecRef) to be called during vfioFD.Release")
	}
	if tracker.hostFDOpenAtUnpin {
		t.Fatalf("vfioFD.Release() called mm.Unpin() while hostFD=%d was still open", memFD)
	}
}
