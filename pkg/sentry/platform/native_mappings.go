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
	"fmt"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sync"
)

type nativeMapping struct {
	offset uint64
	fd     int
	access hostarch.AccessType
}

type nativeMappingSetFunctions struct{}

func (nativeMappingSetFunctions) MinKey() hostarch.Addr     { return 0 }
func (nativeMappingSetFunctions) MaxKey() hostarch.Addr     { return ^hostarch.Addr(0) }
func (nativeMappingSetFunctions) ClearValue(*nativeMapping) {}

func (nativeMappingSetFunctions) Merge(a hostarch.AddrRange, x nativeMapping, _ hostarch.AddrRange, y nativeMapping) (nativeMapping, bool) {
	return x, x.fd == y.fd && x.access == y.access && x.offset+uint64(a.Length()) == y.offset
}

func (nativeMappingSetFunctions) Split(ar hostarch.AddrRange, m nativeMapping, split hostarch.Addr) (nativeMapping, nativeMapping) {
	tail := m
	tail.offset += uint64(split - ar.Start)
	return m, tail
}

type mappingSyscall func(uintptr, ...arch.SyscallArgument) (uintptr, error)

// NativeMappings serializes mmap, munmap, and mprotect in one host mm. Its
// extents describe host VMAs, not resident page-table entries.
type NativeMappings struct {
	mu sync.Mutex

	// +checklocks:mu
	extents nativeMappingSet
}

// MapFile preserves existing translations of identical backing.
func (m *NativeMappings) MapFile(call mappingSyscall, addr hostarch.Addr, file memmap.File, fr memmap.FileRange, at hostarch.AccessType, precommit bool) error {
	fd, err := file.DataFD(fr)
	if err != nil {
		return err
	}
	ar, ok := addr.ToRange(fr.Length())
	if !ok {
		return unix.EINVAL
	}
	flags := unix.MAP_SHARED | unix.MAP_FIXED
	if precommit {
		flags |= unix.MAP_POPULATE
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, whole := file.(memmap.WholeASMappingFile); whole {
		// A hole must be filled by remapping the entire device
		// extent, not a nonzero-offset submap.
		if m.hasBackingLocked(ar, fd, fr.Start) {
			return m.protectRangeLocked(call, ar, at)
		}
		_, gap := m.extents.Find(ar.Start)
		if gap.Ok() && gap.End() < ar.End {
			gap = nativeMappingGapIterator{}
		}
		return m.mapRangeLocked(call, gap, ar, nativeMapping{fd: fd, offset: fr.Start, access: at}, flags)
	}
	for cursor := ar.Start; cursor < ar.End; {
		seg, gap := m.extents.Find(cursor)
		offset := fr.Start + uint64(cursor-ar.Start)
		var end hostarch.Addr
		if seg.Ok() {
			end = min(ar.End, seg.End())
			old := seg.Value()
			if old.fd == fd && old.offset+uint64(cursor-seg.Start()) == offset {
				if err := m.protectRangeLocked(call, hostarch.AddrRange{Start: cursor, End: end}, at); err != nil {
					return err
				}
				cursor = end
				continue
			}
		} else {
			end = min(ar.End, gap.End())
		}
		window := hostarch.AddrRange{Start: cursor, End: end}
		if err := m.mapRangeLocked(call, gap, window, nativeMapping{fd: fd, offset: offset, access: at}, flags); err != nil {
			return err
		}
		cursor = end
	}
	return nil
}

// +checklocks:m.mu
func (m *NativeMappings) hasBackingLocked(ar hostarch.AddrRange, fd int, offset uint64) bool {
	cursor := ar.Start
	seg := m.extents.LowerBoundSegment(ar.Start)
	for cursor < ar.End {
		if !seg.Ok() || seg.Start() > cursor {
			return false
		}
		old := seg.Value()
		if old.fd != fd || old.offset+uint64(cursor-seg.Start()) != offset+uint64(cursor-ar.Start) {
			return false
		}
		cursor = seg.End()
		seg = seg.NextSegment()
	}
	return true
}

// +checklocks:m.mu
func (m *NativeMappings) mapRangeLocked(call mappingSyscall, gap nativeMappingGapIterator, ar hostarch.AddrRange, backing nativeMapping, flags int) error {
	if !gap.Ok() {
		// MAP_FIXED failure can remove the replaced
		// host VMA, so record removal explicitly
		// before trying new backing.
		if _, err := call(unix.SYS_MUNMAP,
			arch.SyscallArgument{Value: uintptr(ar.Start)},
			arch.SyscallArgument{Value: uintptr(ar.Length())}); err != nil {
			return err
		}
		gap = m.extents.RemoveRange(ar)
	}
	_, err := call(unix.SYS_MMAP,
		arch.SyscallArgument{Value: uintptr(ar.Start)},
		arch.SyscallArgument{Value: uintptr(ar.Length())},
		arch.SyscallArgument{Value: uintptr(backing.access.Prot())},
		arch.SyscallArgument{Value: uintptr(flags)},
		arch.SyscallArgument{Value: uintptr(backing.fd)},
		arch.SyscallArgument{Value: uintptr(backing.offset)})
	if err != nil {
		return err
	}
	m.extents.Insert(gap, ar, backing)
	return nil
}

// Protect changes permissions on installed mappings and does not fill holes.
func (m *NativeMappings) Protect(call mappingSyscall, addr hostarch.Addr, length uint64, at hostarch.AccessType) error {
	ar, ok := addr.ToRange(length)
	if !ok {
		return unix.EINVAL
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.protectRangeLocked(call, ar, at)
}

// +checklocks:m.mu
func (m *NativeMappings) protectRangeLocked(call mappingSyscall, ar hostarch.AddrRange, at hostarch.AccessType) error {
	for cursor := ar.Start; cursor < ar.End; {
		seg := m.extents.LowerBoundSegment(cursor)
		if !seg.Ok() || seg.Start() >= ar.End {
			break
		}
		overlap := seg.Range().Intersect(hostarch.AddrRange{Start: cursor, End: ar.End})
		cursor = overlap.End
		if seg.Value().access == at {
			continue
		}
		if err := nativeProtect(call, overlap, at); err != nil {
			if errno, ok := err.(unix.Errno); ok && errno != unix.ESRCH {
				m.restoreProtectionLocked(call, hostarch.AddrRange{Start: ar.Start, End: overlap.End}, at)
			}
			return err
		}
	}
	for cursor := ar.Start; cursor < ar.End; {
		seg := m.extents.LowerBoundSegment(cursor)
		if !seg.Ok() || seg.Start() >= ar.End {
			break
		}
		overlap := seg.Range().Intersect(hostarch.AddrRange{Start: cursor, End: ar.End})
		cursor = overlap.End
		if seg.Value().access == at {
			continue
		}
		m.extents.Isolate(seg, overlap).ValuePtr().access = at
	}
	m.extents.MergeInsideRange(ar)
	m.extents.MergeOutsideRange(ar)
	return nil
}

// +checklocks:m.mu
func (m *NativeMappings) restoreProtectionLocked(call mappingSyscall, ar hostarch.AddrRange, attempted hostarch.AccessType) {
	for cursor := ar.Start; cursor < ar.End; {
		seg := m.extents.LowerBoundSegment(cursor)
		if !seg.Ok() || seg.Start() >= ar.End {
			break
		}
		overlap := seg.Range().Intersect(hostarch.AddrRange{Start: cursor, End: ar.End})
		old := seg.Value().access
		cursor = overlap.End
		if old == attempted {
			continue
		}
		if err := nativeProtect(call, overlap, old); err != nil {
			if _, unmapErr := call(unix.SYS_MUNMAP,
				arch.SyscallArgument{Value: uintptr(overlap.Start)},
				arch.SyscallArgument{Value: uintptr(overlap.Length())}); unmapErr != nil {
				if unmapErr == unix.ESRCH {
					return
				}
				if _, ok := unmapErr.(unix.Errno); !ok {
					// Unavailable syscall transport.
					return
				}
				// The backing must not remain with guest-invisible permissions.
				panic(fmt.Errorf("mprotect(%v, %v) failed: %w; munmap(%v, %v) failed: %w", overlap, old, err, overlap.Start, overlap.Length(), unmapErr))
			}
			m.extents.RemoveRange(overlap)
		}
	}
}

func nativeProtect(call mappingSyscall, ar hostarch.AddrRange, at hostarch.AccessType) error {
	_, err := call(unix.SYS_MPROTECT,
		arch.SyscallArgument{Value: uintptr(ar.Start)},
		arch.SyscallArgument{Value: uintptr(ar.Length())},
		arch.SyscallArgument{Value: uintptr(at.Prot())})
	return err
}

// Unmap removes the host mappings and releases their tracked backing identity.
func (m *NativeMappings) Unmap(call mappingSyscall, addr hostarch.Addr, length uint64) error {
	ar, ok := addr.ToRange(length)
	if !ok {
		return unix.EINVAL
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, err := call(unix.SYS_MUNMAP,
		arch.SyscallArgument{Value: uintptr(addr)},
		arch.SyscallArgument{Value: uintptr(length)}); err != nil {
		return err
	}
	m.extents.RemoveRange(ar)
	return nil
}
