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
	"slices"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// +stateify savable
type ioDeviceStats struct {
	rbytes, wbytes uint64
	rios, wios     uint64
}

// +stateify savable
type ioController struct {
	parent   *ioController
	vfs      *vfs.VirtualFilesystem
	detached atomicbitops.Bool
	mu       sync.Mutex `state:"nosave"`
	// Every row for an anonymous minor owns an allocator reference.
	// +checklocks:mu
	stats map[uint64]ioDeviceStats
}

func (*ioController) canEnter(context.Context, *kernel.Task) bool { return true }
func (*ioController) cancelEnter(context.Context, *kernel.Task)   {}
func (*ioController) enter(context.Context, *kernel.Task)         {}
func (*ioController) exit(context.Context, *kernel.Task)          {}
func (*ioController) canAttach(context.Context, *attachCtx) bool  { return true }
func (*ioController) cancelAttach(context.Context, *attachCtx)    {}
func (*ioController) attach(context.Context, *attachCtx)          {}

func (ic *ioController) detach() {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	ic.detached.Store(true)
	for key := range ic.stats {
		if uint32(key>>32) == linux.UNNAMED_MAJOR {
			ic.vfs.PutAnonBlockDevMinor(uint32(key))
		}
	}
	ic.stats = nil
}

func (ic *ioController) isActive() bool { return !ic.detached.Load() }

func (ic *ioController) interfaceFiles() []interfaceFile {
	return []interfaceFile{{name: "io.stat", source: &ioStat{ic}, perm: 0444, showAtRoot: true}}
}

func (*ioController) interfaceFileNames() []string { return []string{"io.stat"} }

// IOAccountant returns the I/O controller of the nearest enclosing domain.
func (c *cgroup) IOAccountant() kernel.CgroupIOAccountant {
	if set := c.closestCtrls.Load(); set != nil {
		if ic, ok := set[kernel.Cgroup2IO].(*ioController); ok {
			return ic
		}
	}
	return nil
}

func (ic *ioController) AccountRead(major, minor uint32, bytes uint64) {
	ic.account(major, minor, ioDeviceStats{rbytes: bytes, rios: 1})
}

func (ic *ioController) AccountWrite(major, minor uint32, bytes uint64) {
	ic.account(major, minor, ioDeviceStats{wbytes: bytes, wios: 1})
}

// WritebackParent implements fsutil.WritebackGroup.
func (ic *ioController) WritebackParent() fsutil.WritebackGroup {
	if ic.parent == nil {
		return nil
	}
	return ic.parent
}

// AccountWriteLocal implements fsutil.WritebackGroup.
func (ic *ioController) AccountWriteLocal(major, minor uint32, bytes uint64) {
	ic.accountLocal(major, minor, ioDeviceStats{wbytes: bytes, wios: 1})
}

func (ic *ioController) account(major, minor uint32, delta ioDeviceStats) {
	for curr := ic; curr != nil; curr = curr.parent {
		curr.accountLocal(major, minor, delta)
	}
}

func (ic *ioController) accountLocal(major, minor uint32, delta ioDeviceStats) {
	key := uint64(major)<<32 | uint64(minor)
	ic.mu.Lock()
	defer ic.mu.Unlock()
	if ic.detached.Load() {
		return
	}
	if ic.stats == nil {
		ic.stats = make(map[uint64]ioDeviceStats)
	}
	s, ok := ic.stats[key]
	if !ok && major == linux.UNNAMED_MAJOR {
		ic.vfs.IncAnonBlockDevMinor(minor)
	}
	s.rbytes += delta.rbytes
	s.wbytes += delta.wbytes
	s.rios += delta.rios
	s.wios += delta.wios
	ic.stats[key] = s
}

// +stateify savable
type ioStat struct {
	io *ioController
}

func (is *ioStat) Generate(_ context.Context, buf *bytes.Buffer) error {
	type row struct {
		key   uint64
		stats ioDeviceStats
	}
	is.io.mu.Lock()
	if is.io.detached.Load() {
		is.io.mu.Unlock()
		return linuxerr.ENODEV
	}
	rows := make([]row, 0, len(is.io.stats))
	for key, stats := range is.io.stats {
		rows = append(rows, row{key, stats})
	}
	is.io.mu.Unlock()
	slices.SortFunc(rows, func(a, b row) int {
		switch {
		case a.key < b.key:
			return -1
		case a.key > b.key:
			return 1
		default:
			return 0
		}
	})
	for _, row := range rows {
		s := row.stats
		fmt.Fprintf(buf, "%d:%d rbytes=%d wbytes=%d rios=%d wios=%d dbytes=0 dios=0\n", row.key>>32, uint32(row.key), s.rbytes, s.wbytes, s.rios, s.wios)
	}
	return nil
}
