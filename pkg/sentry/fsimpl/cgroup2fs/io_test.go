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

package cgroup2fs

import (
	"bytes"
	"fmt"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsutil"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/state"
)

func TestIOChargesRemainInAncestorsAfterDetach(t *testing.T) {
	root := &ioController{}
	child := &ioController{parent: root}
	sibling := &ioController{parent: root}
	const dev = 8<<32 | 2
	child.AccountRead(8, 2, 4096)
	// This write started before detach and completes afterward.
	child.detach()
	child.AccountWrite(8, 2, 8192)
	sibling.AccountWrite(8, 2, 4096)
	root.mu.Lock()
	got := root.stats[dev]
	root.mu.Unlock()
	if want := (ioDeviceStats{rbytes: 4096, wbytes: 12288, rios: 1, wios: 2}); got != want {
		t.Fatalf("root stats after both children performed I/O = %+v, want %+v", got, want)
	}
	sibling.mu.Lock()
	got = sibling.stats[dev]
	sibling.mu.Unlock()
	if want := (ioDeviceStats{wbytes: 4096, wios: 1}); got != want {
		t.Fatalf("sibling stats after child completed I/O = %+v, want %+v", got, want)
	}
}

func TestCoalescedWritebackCountsOncePerController(t *testing.T) {
	root := &ioController{}
	parent := &ioController{parent: root}
	left := &ioController{parent: parent}
	right := &ioController{parent: parent}
	var dirty fsutil.DirtySet
	defer dirty.RemoveAllAndAccount()
	dirty.MarkDirty(memmap.MappableRange{End: 2048}, fsutil.WritebackOwner{Cgroup: left})
	dirty.MarkDirty(memmap.MappableRange{Start: 2048, End: 6144}, fsutil.WritebackOwner{Cgroup: right})
	dirty.MarkDirty(memmap.MappableRange{Start: 6144, End: 8192}, fsutil.WritebackOwner{Cgroup: parent})

	check := func(name string, ic *ioController, want ioDeviceStats) {
		t.Helper()
		ic.mu.Lock()
		got := ic.stats[8<<32|2]
		ic.mu.Unlock()
		if got != want {
			t.Errorf("%s writeback stats = %+v, want %+v", name, got, want)
		}
	}
	dirty.AccountWriteback(memmap.MappableRange{End: 4096}, 8, 2)
	check("left", left, ioDeviceStats{wbytes: 2048, wios: 1})
	check("right", right, ioDeviceStats{wbytes: 2048, wios: 1})
	check("parent", parent, ioDeviceStats{wbytes: 4096, wios: 1})
	check("root", root, ioDeviceStats{wbytes: 4096, wios: 1})

	right.detach()
	dirty.AccountWriteback(memmap.MappableRange{Start: 4096, End: 8192}, 8, 2)
	check("detached right", right, ioDeviceStats{})
	check("parent", parent, ioDeviceStats{wbytes: 8192, wios: 2})
	check("root", root, ioDeviceStats{wbytes: 8192, wios: 2})
}

func TestIOStatRetainsDeviceIdentityAcrossRestore(t *testing.T) {
	ctx := context.Background()
	devs := &vfs.VirtualFilesystem{}
	if err := devs.Init(ctx); err != nil {
		t.Fatal(err)
	}
	defer devs.Release(ctx)
	first, err := devs.GetAnonBlockDevMinor()
	if err != nil {
		t.Fatal(err)
	}
	defer devs.PutAnonBlockDevMinor(first)

	root := &ioController{vfs: devs}
	defer root.detach()
	child := &ioController{vfs: devs, parent: root}
	defer child.detach()
	child.AccountRead(linux.UNNAMED_MAJOR, first, 21)

	var saved bytes.Buffer
	if _, err := state.Save(ctx, &saved, &child); err != nil {
		t.Fatalf("save controller and allocator: %v", err)
	}
	var restored *ioController
	if _, err := state.Load(ctx, &saved, &restored); err != nil {
		t.Fatalf("restore controller and allocator: %v", err)
	}
	restoredDevs := restored.vfs
	defer restoredDevs.Release(ctx)
	defer restored.parent.detach()
	defer restored.detach()

	restored.AccountWrite(linux.UNNAMED_MAJOR, first, 13)
	restored.detach()
	if err := (&ioStat{io: restored}).Generate(ctx, &bytes.Buffer{}); !linuxerr.Equals(linuxerr.ENODEV, err) {
		t.Errorf("retired io.stat read = %v, want ENODEV", err)
	}
	restored.AccountWrite(linux.UNNAMED_MAJOR, first, 17)
	restoredDevs.PutAnonBlockDevMinor(first)

	second, err := restoredDevs.GetAnonBlockDevMinor()
	if err != nil {
		t.Fatal(err)
	}
	defer restoredDevs.PutAnonBlockDevMinor(second)
	if second == first {
		t.Fatalf("allocator reused %d while its io.stat row was visible", first)
	}
	restored.parent.AccountRead(linux.UNNAMED_MAJOR, second, 29)
	var report bytes.Buffer
	if err := (&ioStat{io: restored.parent}).Generate(ctx, &report); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("%d:%d rbytes=21 wbytes=30 rios=1 wios=2 dbytes=0 dios=0\n%d:%d rbytes=29 wbytes=0 rios=1 wios=0 dbytes=0 dios=0\n",
		linux.UNNAMED_MAJOR, first, linux.UNNAMED_MAJOR, second)
	if got := report.String(); got != want {
		t.Errorf("io.stat merged unrelated device lifetimes: got %q, want %q", got, want)
	}

	restored.parent.detach()
	reused, err := restoredDevs.GetAnonBlockDevMinor()
	if err != nil {
		t.Fatal(err)
	}
	defer restoredDevs.PutAnonBlockDevMinor(reused)
	if reused != first {
		t.Errorf("allocator returned %d after the last old row retired; want %d", reused, first)
	}
}
