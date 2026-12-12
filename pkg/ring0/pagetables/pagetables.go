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

// Package pagetables provides a generic implementation of pagetables.
//
// The core functions must be safe to call from a nosplit context. Furthermore,
// this pagetables implementation goes to lengths to ensure that all functions
// are free from runtime allocation. Calls to NewPTEs/FreePTEs may be made
// during walks, but these can be cached elsewhere if required.
package pagetables

import (
	"gvisor.dev/gvisor/pkg/hostarch"
)

// PageTables is a set of page tables.
type PageTables struct {
	// Allocator is used to allocate nodes.
	Allocator Allocator

	// root is the pagetable root.
	//
	// For same archs such as amd64, the upper of the PTEs is cloned
	// from and owned by upperSharedPageTables which are shared among
	// many PageTables if upperSharedPageTables is not nil.
	root *PTEs

	// rootPhysical is the cached physical address of the root.
	//
	// This is saved only to prevent constant translation.
	rootPhysical uintptr

	// archPageTables includes architecture-specific features.
	archPageTables

	// upperSharedPageTables represents a read-only shared upper
	// of the Pagetable. When it is not nil, the upper is not
	// allowed to be modified.
	upperSharedPageTables *PageTables

	// upperStart is the start address of the upper portion that
	// are shared from upperSharedPageTables
	upperStart uintptr

	// readOnlyShared indicates the Pagetables are read-only and
	// own the ranges that are shared with other Pagetables.
	readOnlyShared bool

	// largeAddressesEnabled indicates the Pagetables support addresses
	// larger than 48 bits.
	largeAddressesEnabled bool
}

// PageSize returns the size of the memory mapped by a last-level page table
// entry, i.e. the page size of the translation granule used by page tables.
func PageSize() uintptr {
	return pteSize
}

// Init initializes a set of PageTables.
//
// +checkescape:hard,stack
//
//go:nosplit
func (p *PageTables) Init(allocator Allocator) {
	p.Allocator = allocator
	p.root = p.Allocator.NewPTEs()
	p.rootPhysical = p.Allocator.PhysicalFor(p.root)
}

// NewWithUpper returns new PageTables.
//
// upperSharedPageTables are used for mapping the upper of addresses,
// starting at upperStart. These pageTables should not be touched (as
// invalidations may be incorrect) after they are passed as an
// upperSharedPageTables. Only when all dependent PageTables are gone
// may they be used. The intenteded use case is for kernel page tables,
// which are static and fixed.
//
// Precondition: upperStart must be between canonical ranges.
// Precondition: upperStart must be pgdSize aligned.
// precondition: upperSharedPageTables must be marked read-only shared.
func NewWithUpper(a Allocator, upperSharedPageTables *PageTables, upperStart uintptr) *PageTables {
	p := new(PageTables)
	p.Init(a)

	if upperSharedPageTables != nil {
		if !upperSharedPageTables.readOnlyShared {
			panic("Only read-only shared pagetables can be used as upper")
		}
		p.upperSharedPageTables = upperSharedPageTables
		p.upperStart = upperStart
	}

	p.InitArch(a)
	return p
}

// New returns new PageTables.
func New(a Allocator) *PageTables {
	return NewWithUpper(a, nil, 0)
}

// mapVisitor is used for map.
type mapVisitor struct {
	target   uintptr // Input.
	physical uintptr // Input.
	opts     MapOpts // Input.
	prev     bool    // Output.
}

// visit is used for map.
//
//go:nosplit
func (v *mapVisitor) visit(start uintptr, pte *PTE, align uintptr) bool {
	p := v.physical + (start - v.target)
	if pte.Valid() && (pte.Address() != p || pte.Opts() != v.opts) {
		v.prev = true
	}
	if p&align != 0 {
		// We will install entries at a smaller granulaity if we don't
		// install a valid entry here, however we must zap any existing
		// entry to ensure this happens.
		pte.Clear()
		return true
	}
	pte.Set(p, v.opts)
	return true
}

//go:nosplit
func (*mapVisitor) requiresAlloc() bool { return true }

//go:nosplit
func (*mapVisitor) mutates() bool { return true }

// Map installs a mapping with the given physical address.
//
// True is returned iff there was a previous mapping in the range.
//
// Precondition: addr & length must be page-aligned, their sum must not overflow.
//
// +checkescape:hard,stack
//
//go:nosplit
func (p *PageTables) Map(addr hostarch.Addr, length uintptr, opts MapOpts, physical uintptr) bool {
	if p.readOnlyShared {
		panic("Should not modify read-only shared pagetables.")
	}
	if uintptr(addr)+length < uintptr(addr) {
		panic("addr & length overflow")
	}
	if p.upperSharedPageTables != nil {
		// ignore change to the read-only upper shared portion.
		if uintptr(addr) >= p.upperStart {
			return false
		}
		if uintptr(addr)+length > p.upperStart {
			length = p.upperStart - uintptr(addr)
		}
	}
	w := mapWalker{
		pageTables: p,
		visitor: mapVisitor{
			target:   uintptr(addr),
			physical: physical,
			opts:     opts,
		},
	}
	w.iterateRange(uintptr(addr), uintptr(addr)+length)
	return w.visitor.prev
}

// unmapVisitor is used for unmap.
type unmapVisitor struct {
	count int
}

//go:nosplit
func (*unmapVisitor) requiresAlloc() bool { return false }

//go:nosplit
func (*unmapVisitor) mutates() bool { return true }

// visit unmaps the given entry.
//
//go:nosplit
func (v *unmapVisitor) visit(start uintptr, pte *PTE, align uintptr) bool {
	pte.Clear()
	v.count++
	return true
}

// Unmap unmaps the given range.
//
// True is returned iff there was a previous mapping in the range.
//
// Precondition: addr & length must be page-aligned, their sum must not overflow.
//
// +checkescape:hard,stack
//
//go:nosplit
func (p *PageTables) Unmap(addr hostarch.Addr, length uintptr) bool {
	if p.readOnlyShared {
		panic("Should not modify read-only shared pagetables.")
	}
	if uintptr(addr)+length < uintptr(addr) {
		panic("addr & length overflow")
	}
	if p.upperSharedPageTables != nil {
		// ignore change to the read-only upper shared portion.
		if uintptr(addr) >= p.upperStart {
			return false
		}
		if uintptr(addr)+length > p.upperStart {
			length = p.upperStart - uintptr(addr)
		}
	}
	w := unmapWalker{
		pageTables: p,
		visitor: unmapVisitor{
			count: 0,
		},
	}
	w.iterateRange(uintptr(addr), uintptr(addr)+length)
	return w.visitor.count > 0
}

// emptyVisitor is used for emptiness checks.
type emptyVisitor struct {
	count int
}

//go:nosplit
func (*emptyVisitor) requiresAlloc() bool { return false }

//go:nosplit
func (*emptyVisitor) mutates() bool { return false }

// visit unmaps the given entry.
//
//go:nosplit
func (v *emptyVisitor) visit(start uintptr, pte *PTE, align uintptr) bool {
	v.count++
	return true
}

// IsEmpty checks if the given range is empty.
//
// Precondition: addr & length must be page-aligned.
//
// +checkescape:hard,stack
//
//go:nosplit
func (p *PageTables) IsEmpty(addr hostarch.Addr, length uintptr) bool {
	w := emptyWalker{
		pageTables: p,
	}
	w.iterateRange(uintptr(addr), uintptr(addr)+length)
	return w.visitor.count == 0
}

// lookupVisitor is used for lookup.
type lookupVisitor struct {
	target   uintptr // Output.
	physical uintptr // Output.
	size     uintptr // Output.
	opts     MapOpts // Output.
}

// visit matches the given address.
//
//go:nosplit
func (v *lookupVisitor) visit(start uintptr, pte *PTE, align uintptr) bool {
	if !pte.Valid() {
		return true
	}
	// Is this within the current range?
	v.target = start &^ align
	v.physical = pte.Address()
	v.size = (align + 1)
	v.opts = pte.Opts()
	return false
}

//go:nosplit
func (*lookupVisitor) requiresAlloc() bool { return false }

//go:nosplit
func (*lookupVisitor) mutates() bool { return false }

// Lookup returns the virtual and physical bases, size and options of the
// leaf containing addr.
//
// If findFirst is false, then only a mapping for addr will be returned.
// If findFirst is true and addr is not mapped, then the next valid leaf
// after addr may be selected and returned instead.
//
// Note that if size is zero, then no matching entry was found.
//
// +checkescape:hard,stack
//
//go:nosplit
func (p *PageTables) Lookup(addr hostarch.Addr, findFirst bool) (virtual hostarch.Addr, physical, size uintptr, opts MapOpts) {
	mask := uintptr(pteSize - 1)
	addr &^= hostarch.Addr(mask)
	end := ^hostarch.Addr(0) &^ hostarch.Addr(mask)
	if !findFirst {
		end = addr + 1
	}
	return p.lookup(addr, end)
}

// +checkescape:hard,stack
//
//go:nosplit
func (p *PageTables) lookup(start, end hostarch.Addr) (virtual hostarch.Addr, physical, size uintptr, opts MapOpts) {
	w := lookupWalker{pageTables: p, visitor: lookupVisitor{target: uintptr(start)}}
	w.iterateRange(uintptr(start), uintptr(end))
	return hostarch.Addr(w.visitor.target), w.visitor.physical, w.visitor.size, w.visitor.opts
}

// MarkReadOnlyShared marks the pagetables read-only and can be shared.
//
// It is usually used on the pagetables that are used as the upper
func (p *PageTables) MarkReadOnlyShared() {
	p.readOnlyShared = true
}

// PrefaultRootTable touches the root table page to be sure that its physical
// page is mapped. The runtime allocator backs PTEs with plain Go heap pages
// (new(PTEs), no mlock / MAP_POPULATE / memfile pinning), so Linux can
// reclaim the root page under memory pressure. Touching it from sentry
// context right before SwitchToUser guarantees the page is resident when
// iret/sysret loads CR3, avoiding rare host page faults that have been
// observed to manifest as vCPU bounce stalls (state=7, userExits stuck).
//
//go:nosplit
//go:noinline
func (p *PageTables) PrefaultRootTable() PTE {
	return p.root[0]
}

// ParkedTranslations keeps the backing of actual PTEs made inaccessible by
// Protect. It does not include unpopulated addresses and does not own backing
// references. Callers serialize it with the associated page tables, and forget
// an address before replacing its backing or releasing the backing reference.
type ParkedTranslations struct {
	entries []parkedTranslation
}

type parkedTranslation struct {
	ar       hostarch.AddrRange
	physical uintptr
	opts     MapOpts
}

// VisitForkTranslations visits only current valid leaves and parked leaves,
// clipped to ar. Callers serialize it with page table edits, and parked
// ranges may be visited out of order.
func (p *ParkedTranslations) VisitForkTranslations(pt *PageTables, ar hostarch.AddrRange, visit func(hostarch.AddrRange) error) error {
	var run hostarch.AddrRange
	for cursor := ar.Start; cursor < ar.End; {
		base, _, size, _ := pt.lookup(cursor&^hostarch.Addr(pteSize-1), ar.End)
		if size == 0 || base >= ar.End {
			break
		}
		leaf := hostarch.AddrRange{Start: max(base, cursor), End: base + min(hostarch.Addr(size), ar.End-base)}
		cursor = leaf.End
		if run.End == leaf.Start && run.Length() != 0 {
			run.End = leaf.End
			continue
		}
		if run.Length() != 0 {
			if err := visit(run); err != nil {
				return err
			}
		}
		run = leaf
	}
	if run.Length() != 0 {
		if err := visit(run); err != nil {
			return err
		}
	}
	for _, e := range p.entries {
		mapped := ar.Intersect(e.ar)
		if mapped.Length() == 0 {
			continue
		}
		if err := visit(mapped); err != nil {
			return err
		}
	}
	return nil
}

// Forget discards parked PTEs whose backing is unmapped or replaced.
func (p *ParkedTranslations) Forget(ar hostarch.AddrRange) {
	for i := 0; i < len(p.entries); {
		e := &p.entries[i]
		overlap := e.ar.Intersect(ar)
		if overlap.Length() == 0 {
			i++
			continue
		}
		if e.ar.Start < overlap.Start {
			if overlap.End < e.ar.End {
				tail := parkedTranslation{
					ar:       hostarch.AddrRange{Start: overlap.End, End: e.ar.End},
					physical: e.physical + uintptr(overlap.End-e.ar.Start),
					opts:     e.opts,
				}
				e.ar.End = overlap.Start
				p.entries = append(p.entries, tail)
				return
			}
			e.ar.End = overlap.Start
			i++
			continue
		}
		if overlap.End < e.ar.End {
			e.physical += uintptr(overlap.End - e.ar.Start)
			e.ar.Start = overlap.End
			i++
			continue
		}
		last := len(p.entries) - 1
		p.entries[i] = p.entries[last]
		p.entries = p.entries[:last]
	}
}

// Protect updates only installed or parked translations. prepare switches to
// the execution mode required to edit a page table, if the backend needs it.
// The caller must invalidate active TLBs before recycling freed page tables.
func (p *ParkedTranslations) Protect(pt *PageTables, ar hostarch.AddrRange, at hostarch.AccessType, prepare func()) bool {
	at = at.Effective()
	changed := false
	for cursor := ar.Start; cursor < ar.End; {
		base, phys, size, opts := pt.lookup(cursor, ar.End)
		if size == 0 || base >= ar.End {
			break
		}
		mapped := hostarch.AddrRange{Start: max(cursor, base), End: base + min(hostarch.Addr(size), ar.End-base)}
		phys += uintptr(mapped.Start - base)
		cursor = mapped.End
		if !at.Any() {
			if len(p.entries) > 0 {
				last := &p.entries[len(p.entries)-1]
				if last.ar.End == mapped.Start && last.opts == opts && last.physical+uintptr(last.ar.Length()) == phys {
					last.ar.End = mapped.End
					changed = true
					continue
				}
			}
			p.entries = append(p.entries, parkedTranslation{
				ar:       mapped,
				physical: phys,
				opts:     opts,
			})
			changed = true
			continue
		}
		perms := at
		// A new write permission requires a writable host backing mapping.
		// Keep the translation read-only until MapFile handles the write.
		perms.Write = perms.Write && opts.AccessType.Write
		if opts.AccessType != perms {
			opts.AccessType = perms
			if prepare != nil {
				prepare()
			}
			pt.Map(mapped.Start, uintptr(mapped.Length()), opts, phys)
			changed = true
		}
	}
	if !at.Any() {
		if changed {
			if prepare != nil {
				prepare()
			}
			pt.Unmap(ar.Start, uintptr(ar.Length()))
		}
		return changed
	}
	for _, e := range p.entries {
		mapped := ar.Intersect(e.ar)
		if mapped.Length() == 0 {
			continue
		}
		opts := e.opts
		opts.AccessType = at
		opts.AccessType.Write = at.Write && e.opts.AccessType.Write
		if prepare != nil {
			prepare()
		}
		pt.Map(mapped.Start, uintptr(mapped.Length()), opts, e.physical+uintptr(mapped.Start-e.ar.Start))
		changed = true
	}
	p.Forget(ar)
	return changed
}
