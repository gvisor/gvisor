// Copyright 2018 The gVisor Authors.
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
	goContext "context"
	"fmt"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// InvalidateUnsavable invokes memmap.Mappable.InvalidateUnsavable on all
// Mappables mapped by mm that are not already in invalidated, recording each
// invalidated Mappable in invalidated.
//
// Preconditions:
//   - The kernel must be paused.
//   - invalidated must be non-nil and scoped to a single paused save; reusing
//     it after tasks resume would skip newly created translations.
//
// +checklocksexclude:mm.mappingMu
func (mm *MemoryManager) InvalidateUnsavable(ctx context.Context, invalidated map[memmap.Mappable]struct{}) error {
	mm.mappingMu.RLock()
	defer mm.mappingMu.RUnlock()
	var prev memmap.Mappable
	for vseg := mm.vmas.FirstSegment(); vseg.Ok(); vseg = vseg.NextSegment() {
		m := vseg.ValuePtr().mappable
		if m == nil || m == prev {
			continue
		}
		prev = m
		if _, ok := invalidated[m]; ok {
			continue
		}
		if err := m.InvalidateUnsavable(ctx); err != nil {
			return err
		}
		invalidated[m] = struct{}{}
	}
	return nil
}

// afterLoad is invoked by stateify.
func (mm *MemoryManager) afterLoad(ctx goContext.Context) {
	mm.mf = pgalloc.MemoryFileFromContext(ctx)
	mm.haveASIO = mm.p.SupportsAddressSpaceIO()
	if mm.users.Load() != 0 {
		as, err := mm.p.NewAddressSpace(platform.AddressSpaceOptions{
			DisableSyscallPatching: mm.syscallPatchingDisabled, // +checklocksforce: Restore is exclusive.
		})
		if err != nil {
			panic(fmt.Sprintf("failed to create AddressSpace after restore: %v", err))
		}
		mm.as = as
	}
}

// afterLoad is invoked by stateify.
func (m *SpecialMappable) afterLoad(ctx goContext.Context) {
	m.mf = pgalloc.MemoryFileFromContext(ctx)
}

const (
	vmaRealPermsRead = 1 << iota
	vmaRealPermsWrite
	vmaRealPermsExecute
	vmaEffectivePermsRead
	vmaEffectivePermsWrite
	vmaEffectivePermsExecute
	vmaMaxPermsRead
	vmaMaxPermsWrite
	vmaMaxPermsExecute
	vmaPrivate
	vmaGrowsDown
	vmaIsStack
)

func (v *vma) saveRealPerms() int {
	var b int
	if v.realPerms.Read {
		b |= vmaRealPermsRead
	}
	if v.realPerms.Write {
		b |= vmaRealPermsWrite
	}
	if v.realPerms.Execute {
		b |= vmaRealPermsExecute
	}
	if v.effectivePerms.Read {
		b |= vmaEffectivePermsRead
	}
	if v.effectivePerms.Write {
		b |= vmaEffectivePermsWrite
	}
	if v.effectivePerms.Execute {
		b |= vmaEffectivePermsExecute
	}
	if v.maxPerms.Read {
		b |= vmaMaxPermsRead
	}
	if v.maxPerms.Write {
		b |= vmaMaxPermsWrite
	}
	if v.maxPerms.Execute {
		b |= vmaMaxPermsExecute
	}
	if v.private {
		b |= vmaPrivate
	}
	if v.growsDown {
		b |= vmaGrowsDown
	}
	if v.isStack {
		b |= vmaIsStack
	}
	return b
}

func (v *vma) loadRealPerms(_ goContext.Context, b int) {
	if b&vmaRealPermsRead > 0 {
		v.realPerms.Read = true
	}
	if b&vmaRealPermsWrite > 0 {
		v.realPerms.Write = true
	}
	if b&vmaRealPermsExecute > 0 {
		v.realPerms.Execute = true
	}
	if b&vmaEffectivePermsRead > 0 {
		v.effectivePerms.Read = true
	}
	if b&vmaEffectivePermsWrite > 0 {
		v.effectivePerms.Write = true
	}
	if b&vmaEffectivePermsExecute > 0 {
		v.effectivePerms.Execute = true
	}
	if b&vmaMaxPermsRead > 0 {
		v.maxPerms.Read = true
	}
	if b&vmaMaxPermsWrite > 0 {
		v.maxPerms.Write = true
	}
	if b&vmaMaxPermsExecute > 0 {
		v.maxPerms.Execute = true
	}
	if b&vmaPrivate > 0 {
		v.private = true
	}
	if b&vmaGrowsDown > 0 {
		v.growsDown = true
	}
	if b&vmaIsStack > 0 {
		v.isStack = true
	}
}

// saveMemoryFile validates and returns the checkpoint ResourceID for f.
func saveMemoryFile(f memmap.File, kind string) checkpoint.ResourceID {
	mf, ok := f.(*pgalloc.MemoryFile)
	if !ok {
		panic(fmt.Sprintf("Can't save %s with non-MemoryFile of type %T", kind, f))
	}
	if !mf.IsSavable() {
		panic(fmt.Sprintf("Can't save %s because its MemoryFile is not savable: %v", kind, mf))
	}
	return mf.ResourceID()
}

// loadMemoryFile resolves a checkpoint ResourceID back to a MemoryFile.
func loadMemoryFile(ctx goContext.Context, resourceID checkpoint.ResourceID, kind string) *pgalloc.MemoryFile {
	if !resourceID.Ok() {
		mf := pgalloc.MemoryFileFromContext(ctx)
		if mf == nil {
			panic(fmt.Sprintf("can't restore %s because CtxMemoryFile was not set", kind))
		}
		return mf
	}
	mfmap := pgalloc.MemoryFileMapFromContext(ctx)
	mf := mfmap[resourceID]
	if mf == nil {
		panic(fmt.Sprintf("can't restore %s because its MemoryFile's resource ID %q was not found in CtxMemoryFileMap", kind, resourceID))
	}
	return mf
}

func (p *pma) saveFile() checkpoint.ResourceID {
	// InvalidateUnsavable should have caused all non-MemoryFile pmas to be
	// invalidated.
	return saveMemoryFile(p.file, "pma" /* kind */)
}

func (p *pma) loadFile(ctx goContext.Context, resourceID checkpoint.ResourceID) {
	p.file = loadMemoryFile(ctx, resourceID, "pma" /* kind */)
}

// savedMemoryFile encodes a nullable MemoryFile for PinnedRange stateify.
//
// +stateify savable
type savedMemoryFile struct {
	present bool
	id      checkpoint.ResourceID
}

// saveFile implements stateify custom saving for PinnedRange.File.
func (pr *PinnedRange) saveFile() savedMemoryFile {
	if pr.File == nil {
		return savedMemoryFile{}
	}
	return savedMemoryFile{
		present: true,
		id:      saveMemoryFile(pr.File, "PinnedRange" /* kind */),
	}
}

// loadFile implements stateify custom loading for PinnedRange.File.
func (pr *PinnedRange) loadFile(ctx goContext.Context, saved savedMemoryFile) {
	if !saved.present {
		pr.File = nil
		return
	}
	pr.File = loadMemoryFile(ctx, saved.id, "PinnedRange" /* kind */)
}
