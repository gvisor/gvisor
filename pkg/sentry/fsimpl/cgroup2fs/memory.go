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
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// +stateify savable
type memory struct {
	c                           *cgroup
	parent                      *memory
	id                          uint32
	detached                    atomicbitops.Bool
	events, localEvents         [memoryEventCount]atomicbitops.Uint64
	eventsFile, localEventsFile *eventFile
	oomGate                     oomGate
	lastHighCharge              uint64
	lastMaxCharge               uint64

	// maxBytes is the memory limit representing the memory.max limit.
	// +checkatomic
	maxBytes atomicbitops.Int64
	// highBytes is the memory limit representing the memory.high limit.
	// +checkatomic
	highBytes atomicbitops.Int64
	// +checkatomic
	maxDeferred atomicbitops.Uint64
	// +checkatomic
	highDeferred atomicbitops.Uint64
	// +checkatomic
	overHigh atomicbitops.Bool `state:"nosave"`
	// +checkatomic
	minBytes atomicbitops.Int64
	// +checkatomic
	lowBytes atomicbitops.Int64
	// oomGroup is the memory.oom.group setting.
	// +checkatomic
	oomGroup atomicbitops.Bool
}

// canEnter implements controller.canEnter.
func (m *memory) canEnter(ctx context.Context, t *kernel.Task) bool { return true }

// cancelEnter implements controller.cancelEnter.
func (m *memory) cancelEnter(ctx context.Context, t *kernel.Task) {}

// enter implements controller.enter.
func (m *memory) enter(ctx context.Context, t *kernel.Task) {}

// exit implements controller.exit.
func (m *memory) exit(ctx context.Context, t *kernel.Task) {}

// canAttach implements controller.canAttach.
func (m *memory) canAttach(ctx context.Context, actx *attachCtx) bool { return true }

// cancelAttach implements controller.cancelAttach.
func (m *memory) cancelAttach(ctx context.Context, actx *attachCtx) {}

// attach implements controller.attach.
func (m *memory) attach(ctx context.Context, actx *attachCtx) {
	for t := range actx.tasks {
		t.SetMemCgID(m.id)
	}
}

// interfaceFiles implements controller.interfaceFiles.
func (m *memory) interfaceFiles() []interfaceFile {
	return []interfaceFile{
		{name: "memory.events", source: &memoryEvents{m: m}, perm: 0444, isEvent: true, onEventCreated: func(f *eventFile) { m.eventsFile = f }},
		{name: "memory.events.local", source: &memoryEvents{m: m, local: true}, perm: 0444, isEvent: true, onEventCreated: func(f *eventFile) { m.localEventsFile = f }},
		{name: "memory.stat", source: &memoryStat{m: m}, perm: 0444, showAtRoot: true},
		{name: "memory.current", source: &memoryCurrent{m: m}, perm: 0444},
		{name: "memory.max", source: &memoryMax{m: m}, perm: 0644},
		{name: "memory.high", source: &memoryThreshold{m: m, kind: thresholdHigh}, perm: 0644},
		{name: "memory.min", source: &memoryThreshold{m: m, kind: thresholdMin}, perm: 0644},
		{name: "memory.low", source: &memoryThreshold{m: m, kind: thresholdLow}, perm: 0644},
		{name: "memory.oom.group", source: &memoryOOMGroup{m: m}, perm: 0644, nsDelegatable: true},
	}
}

// interfaceFileNames implements controller.interfaceFileNames.
func (m *memory) interfaceFileNames() []string {
	return []string{"memory.events", "memory.events.local", "memory.stat", "memory.current", "memory.max", "memory.high", "memory.min", "memory.low", "memory.oom.group"}
}

// +stateify savable
type memoryCurrent struct {
	m *memory
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (mc *memoryCurrent) Generate(ctx context.Context, buf *bytes.Buffer) error {
	stats, err := mc.m.c.memoryUsage()
	if err != nil {
		return err
	}
	fmt.Fprintf(buf, "%d\n", totalMemoryUsage(stats.MemoryStats))
	return nil
}

// +stateify savable
type memoryMax struct {
	m *memory
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (mm *memoryMax) Generate(ctx context.Context, buf *bytes.Buffer) error {
	val := mm.m.maxBytes.Load()
	if val == math.MaxInt64 {
		buf.WriteString("max\n")
	} else {
		fmt.Fprintf(buf, "%d\n", val)
	}
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (mm *memoryMax) Write(ctx context.Context, fd *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if src.NumBytes() > 1024 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]byte, src.NumBytes())
	if _, err := src.CopyIn(ctx, buf); err != nil {
		return 0, err
	}
	val, err := parseMemoryLimit(string(buf))
	if err != nil {
		return 0, linuxerr.EINVAL
	}
	m := mm.m
	fs := m.c.fs
	blocking := val != math.MaxInt64 && (fd == nil || fd.StatusFlags()&linux.O_NONBLOCK == 0)
	deferred := val != math.MaxInt64 && !blocking
	if deferred {
		if _, err := m.c.memoryUsage(); err != nil {
			return 0, err
		}
	}
	if blocking {
		fs.memoryEnforcer.scanMu.Lock()
		defer fs.memoryEnforcer.scanMu.Unlock()
	}
	fs.treeMu.Lock()
	if !m.isActive() || m.c.deleted.Load() {
		fs.treeMu.Unlock()
		return 0, linuxerr.ENODEV
	}
	m.maxBytes.Store(val)
	fs.memoryGeneration++
	seq := fs.updateMemoryEnforcer(m, limitsChanged)
	if deferred {
		m.maxDeferred.Store(seq + 1)
	} else {
		m.maxDeferred.Store(0)
	}
	fs.treeMu.Unlock()
	if blocking {
		if _, err := m.c.scanMemoryLimits(ctx, []*memory{m}, m); err != nil {
			return 0, err
		}
	}
	return int64(len(buf)), nil
}

type memoryThresholdKind uint8

const (
	thresholdHigh memoryThresholdKind = iota
	thresholdMin
	thresholdLow
)

// +stateify savable
type memoryThreshold struct {
	m    *memory
	kind memoryThresholdKind
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (mh *memoryThreshold) Generate(ctx context.Context, buf *bytes.Buffer) error {
	var val int64
	switch mh.kind {
	case thresholdHigh:
		val = mh.m.highBytes.Load()
	case thresholdMin:
		val = mh.m.minBytes.Load()
	case thresholdLow:
		val = mh.m.lowBytes.Load()
	}
	if val == math.MaxInt64 {
		buf.WriteString("max\n")
	} else {
		fmt.Fprintf(buf, "%d\n", val)
	}
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (mh *memoryThreshold) Write(ctx context.Context, fd *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if src.NumBytes() > 1024 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]byte, src.NumBytes())
	if _, err := src.CopyIn(ctx, buf); err != nil {
		return 0, err
	}
	val, err := parseMemoryLimit(string(buf))
	if err != nil {
		return 0, linuxerr.EINVAL
	}
	m := mh.m
	deferred := mh.kind == thresholdHigh && val != math.MaxInt64 && fd != nil && fd.StatusFlags()&linux.O_NONBLOCK != 0
	if deferred {
		if _, err := m.c.memoryUsage(); err != nil {
			return 0, err
		}
	}
	m.c.fs.treeMu.Lock()
	if !m.isActive() || m.c.deleted.Load() {
		m.c.fs.treeMu.Unlock()
		return 0, linuxerr.ENODEV
	}
	switch mh.kind {
	case thresholdHigh:
		if val > m.highBytes.Swap(val) || deferred {
			m.overHigh.Store(false)
		}
	case thresholdMin:
		m.minBytes.Store(val)
	case thresholdLow:
		m.lowBytes.Store(val)
	}
	if mh.kind == thresholdHigh {
		m.c.fs.memoryGeneration++
		seq := m.c.fs.updateMemoryEnforcer(m, limitsChanged)
		if deferred {
			m.highDeferred.Store(seq + 1)
		} else {
			m.highDeferred.Store(0)
		}
	} else {
		m.c.fs.updateMemoryEnforcer(m, protectionChanged)
	}
	m.c.fs.treeMu.Unlock()
	if mh.kind == thresholdHigh && val != math.MaxInt64 && !deferred {
		m.c.fs.kernel.MemoryFile().StartReclaim(pgalloc.ReclaimHigh, m.id).Wait()
	}
	return int64(len(buf)), nil
}

// +stateify savable
type memoryOOMGroup struct {
	m *memory
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (mo *memoryOOMGroup) Generate(ctx context.Context, buf *bytes.Buffer) error {
	if mo.m.oomGroup.Load() {
		buf.WriteString("1\n")
	} else {
		buf.WriteString("0\n")
	}
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (mo *memoryOOMGroup) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if src.NumBytes() > 1024 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]byte, src.NumBytes())
	if _, err := src.CopyIn(ctx, buf); err != nil {
		return 0, err
	}
	str := strings.TrimSpace(string(buf))
	val, err := strconv.ParseInt(str, 10, 64)
	if err != nil || (val != 0 && val != 1) {
		return 0, linuxerr.EINVAL
	}
	mo.m.oomGroup.Store(val == 1)
	return int64(len(buf)), nil
}

// detach implements controller.detach.
func (m *memory) detach() {
	m.detached.Store(true)
	m.c.fs.updateMemoryEnforcer(m, protectionChanged)
}

// +checklocks:c.fs.treeMu
func (c *cgroup) reparentMemoryChargesLocked(retired *memory) {
	var id uint32
	if m, ok := c.closestCtrls.Load()[kernel.Cgroup2Memory].(*memory); ok {
		id = m.id
	}
	c.fs.kernel.MemoryFile().ReparentCgroupCharges(retired.id, id)
	c.fs.memoryGeneration++
}

// isActive implements controller.isActive.
func (m *memory) isActive() bool {
	return !m.detached.Load()
}

func parseMemoryLimit(str string) (int64, error) {
	str, _, _ = strings.Cut(str, "\x00")
	str = strings.Trim(str, " \t\n\v\f\r")
	switch str {
	case "":
		return 0, nil
	case "max":
		return math.MaxInt64, nil
	}
	base, digits := 10, "0123456789"
	switch {
	case strings.HasPrefix(str, "0x"), strings.HasPrefix(str, "0X"):
		base, digits = 16, "0123456789abcdefABCDEF"
		str = str[2:]
	case strings.HasPrefix(str, "0"):
		base, digits = 8, "01234567"
	}
	if len(str) == 0 {
		return 0, linuxerr.EINVAL
	}
	var shift uint
	last := str[len(str)-1]
	if suffix := strings.IndexByte("kKmMgGtTpPeE", last); suffix >= 0 && !(base == 16 && (last == 'e' || last == 'E')) {
		shift = uint(suffix/2+1) * 10
		str = str[:len(str)-1]
	}
	value, err := strconv.ParseUint(str, base, 64)
	if err != nil && (!errors.Is(err, strconv.ErrRange) || strings.TrimLeft(str, digits) != "") {
		return 0, linuxerr.EINVAL
	}
	if value > math.MaxUint64>>shift {
		return math.MaxInt64, nil
	}
	bytes := hostarch.PageRoundDown(value << shift)
	if bytes >= hostarch.PageRoundDown(uint64(math.MaxInt64)) {
		return math.MaxInt64, nil
	}
	return int64(bytes), nil
}
