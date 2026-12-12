// Copyright 2019 The gVisor Authors.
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

package pgalloc

import (
	"context"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
)

// contextID is this package's type for context.Context.Value keys.
type contextID int

const (
	// CtxMemoryFile is a Context.Value key for a MemoryFile.
	CtxMemoryFile contextID = iota

	// CtxMemoryCgroupID is the memory cgroup id which the task belongs to.
	// Its value is *TaskMemoryCgroup (live task source) or uint32
	// (fixed non-task source).
	CtxMemoryCgroupID

	// CtxMemoryFileMap is a Context.Value key for mapping
	// MemoryFileOpts.RestoreID to *MemoryFile. This is used for save/restore.
	CtxMemoryFileMap
)

// MemoryFileFromContext returns the MemoryFile used by ctx, or nil if no such
// MemoryFile exists.
func MemoryFileFromContext(ctx context.Context) *MemoryFile {
	if v := ctx.Value(CtxMemoryFile); v != nil {
		return v.(*MemoryFile)
	}
	return nil
}

// TaskMemoryCgroup tracks a task's current memory cgroup and the last
// charge awaiting a memory.high check on return to userspace.
//
// +stateify savable
type TaskMemoryCgroup struct {
	ID        atomicbitops.Uint32
	ChargedID atomicbitops.Uint32 `state:"nosave"`
}

// MemoryCgroupCharge resolves the owner of a new allocation at registration.
type MemoryCgroupCharge struct {
	task    *TaskMemoryCgroup
	fixedID uint32
}

// ID snapshots the current numeric owner for consumers outside MemoryFile.
func (c MemoryCgroupCharge) ID() uint32 {
	if c.task != nil {
		return c.task.ID.Load()
	}
	return c.fixedID
}

// MemoryCgroupChargeFromContext returns the source of the current memory charge.
func MemoryCgroupChargeFromContext(ctx context.Context) MemoryCgroupCharge {
	switch v := ctx.Value(CtxMemoryCgroupID).(type) {
	case *TaskMemoryCgroup:
		return MemoryCgroupCharge{task: v}
	case uint32:
		return MemoryCgroupCharge{fixedID: v}
	case nil:
		return MemoryCgroupCharge{}
	default:
		panic("invalid memory cgroup context value")
	}
}

// MemoryFileMapFromContext returns the memory file map used by ctx, or nil if
// no such map exists.
func MemoryFileMapFromContext(ctx context.Context) map[checkpoint.ResourceID]*MemoryFile {
	if v := ctx.Value(CtxMemoryFileMap); v != nil {
		return v.(map[checkpoint.ResourceID]*MemoryFile)
	}
	return nil
}
