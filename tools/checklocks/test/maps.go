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

package test

import (
	"slices"
	"unsafe"
)

func testMapEntry(entries map[string]*oneGuardStruct, key string) {
	entries[key].mu.Lock()
	entries[key].guardedField = 1
	if entry, ok := entries[key]; ok {
		entry.guardedField = 2
	}
	entries[key].mu.Unlock()
}

func testMapEntryReplaced(entries map[string]*oneGuardStruct, key string, next *oneGuardStruct) {
	old := entries[key]
	old.mu.Lock()
	entries[key] = next
	old.guardedField = 1
	entries[key].guardedField = 2 // +checklocksfail=invalid field access
	old.mu.Unlock()
}

func testMapEntryStored(entries map[string]*oneGuardStruct, key string, next *oneGuardStruct) {
	next.mu.Lock()
	entries[key] = next
	entries[key].guardedField = 1
	next.mu.Unlock()
}

// The two keys can be equal.
func testMapOtherKeyReplaced(
	entries map[string]*oneGuardStruct,
	key, other string,
	next *oneGuardStruct,
) {
	entries[key].mu.Lock()
	old := entries[key]
	entries[other] = next
	entries[key].guardedField = 1 // +checklocksfail=invalid field access
	old.mu.Unlock()
}

func testMapEntryReplacedInBranch(
	entries map[string]*oneGuardStruct,
	key string,
	next *oneGuardStruct,
	replace bool,
) {
	old := entries[key]
	old.mu.Lock()
	if replace {
		entries[key] = next
	}
	// The first failure is for next, and the second is for the joined paths.
	entries[key].guardedField = 1 // +checklocksfail=invalid field access|invalid field access
	old.mu.Unlock()
}

func testMapStructEntry(entries map[string]nestedGuardStruct, key string, next nestedGuardStruct) {
	old := entries[key].ptr
	old.mu.Lock()
	entries[key].ptr.guardedField = 1
	entries[key] = next
	entries[key].ptr.guardedField = 2 // +checklocksfail=invalid field access
	old.mu.Unlock()
}

func testCallbackMapEntry(entries map[string]*oneGuardStruct, key string, xs []int) {
	entries[key].mu.Lock()
	slices.ContainsFunc(xs, func(i int) bool { return entries[key].guardedField == i })
	entries[key].mu.Unlock()
}

func testCallbackReplacesMapEntry(
	entries map[string]*oneGuardStruct,
	key string,
	next *oneGuardStruct,
	xs []int,
) {
	old := entries[key]
	old.mu.Lock()
	slices.ContainsFunc(xs, func(i int) bool {
		entries[key] = next
		return entries[key].guardedField == i // +checklocksfail=invalid field access
	})
	old.mu.Unlock()
}

// The first invocation reads the locked entry, and a later one reads next.
func testCallbackReplacesMapEntryLater(
	entries map[string]*oneGuardStruct,
	key string,
	next *oneGuardStruct,
	xs []int,
) {
	old := entries[key]
	old.mu.Lock()
	slices.ContainsFunc(xs, func(i int) bool {
		found := entries[key].guardedField == i // +checklocksfail=invalid field access
		entries[key] = next
		return found
	})
	entries[key].guardedField = 1 // +checklocksfail=invalid field access
	old.mu.Unlock()
}

func testMapNarrowedKey(entries map[int]*oneGuardStruct, i int) {
	entries[i].mu.Lock()
	entries[int(uint8(i))].guardedField = 1 // +checklocksfail=invalid field access
	entries[i].mu.Unlock()
}

func testMapUnsignedKey(entries map[int]*oneGuardStruct, i int8) {
	entries[int(i)].mu.Lock()
	entries[int(uint16(i))].guardedField = 1 // +checklocksfail=invalid field access
	entries[int(i)].mu.Unlock()
}

func testMapWidenedKey(entries map[int]*oneGuardStruct, i uint8) {
	entries[int(i)].mu.Lock()
	entries[int(int16(i))].guardedField = 1
	entries[int(i)].mu.Unlock()
}

func testMapRepeatedConversion(entries map[uint8]*oneGuardStruct, i int) {
	entries[uint8(i)].mu.Lock()
	entries[uint8(i)].guardedField = 1
	entries[uint8(i)].mu.Unlock()
}

func testMapRoundTripKey(entries map[uint8]*oneGuardStruct, i uint8) {
	wide := int(i)
	entries[i].mu.Lock()
	entries[uint8(wide)].guardedField = 1
	entries[i].mu.Unlock()
}

func testMapAddressKey(entries map[uintptr]*oneGuardStruct, p *int) {
	entries[uintptr(unsafe.Pointer(p))].mu.Lock()
	entries[uintptr(unsafe.Pointer(p))].guardedField = 1
	entries[uintptr(uint8(uintptr(unsafe.Pointer(p))))].guardedField = 1 // +checklocksfail=invalid field access
	entries[uintptr(unsafe.Pointer(p))].mu.Unlock()
}

func testMapTypeParameterKey[I ~uint8 | ~uint16](entries map[int]*oneGuardStruct, i, j I) {
	entries[int(i)].mu.Lock()
	entries[int(i)].guardedField = 1
	entries[int(j)].guardedField = 1 // +checklocksfail=invalid field access
	entries[int(i)].mu.Unlock()
}

func testMapBytesKey(entries map[string]*oneGuardStruct, key, other []byte) {
	entries[string(key)].mu.Lock()
	entries[string(key)].guardedField = 1
	entries[string(other)].guardedField = 1 // +checklocksfail=invalid field access
	entries[string(key)].mu.Unlock()
}

// +checklocksacquire:s.ptr.mu
func testMapWritesKeepOtherMemory(
	s, next *nestedGuardStruct,
	entries map[string]*nestedGuardStruct,
	early bool,
) {
	entries["a"] = next
	entries["b"] = next
	if early {
		s.ptr.mu.Lock()
		return
	}
	s.ptr.mu.Lock()
}

// +checklocksacquire:s.ptr.mu
func testCounterKeepsOtherMemory(
	s *nestedGuardStruct,
	counts map[string]int,
	seen map[string]struct{},
	early bool,
) {
	counts["key"]++
	if early {
		counts["early"]++
		seen["early"] = struct{}{}
	}
	if counts["key"] > 1 {
		s.ptr.mu.Lock()
		return
	}
	s.ptr.mu.Lock()
}

func testMapNestedKey(entries map[int]*oneGuardStruct, indexes map[string]int, a, b string) {
	entries[indexes[a]].mu.Lock()
	entries[indexes[a]].guardedField = 1
	entries[indexes[b]].guardedField = 1 // +checklocksfail=invalid field access
	entries[indexes[a]].mu.Unlock()
}

func testMapWritesAroundRead(
	entries map[string]*oneGuardStruct,
	key, other string,
	next *oneGuardStruct,
) {
	entries[other] = next
	old := entries[key]
	old.mu.Lock()
	entries[key].guardedField = 1
	entries[other] = next
	entries[key].guardedField = 2 // +checklocksfail=invalid field access
	old.mu.Unlock()
}

func testSliceConvertedIndex(elements []*oneGuardStruct, i int, j uint8) {
	elements[i].mu.Lock()
	elements[uint8(i)].guardedField = 1 // +checklocksfail=invalid field access
	elements[i].mu.Unlock()

	elements[j].mu.Lock()
	elements[int(j)].guardedField = 1
	elements[j].mu.Unlock()
}

func testSliceUnsignedIndex(elements []*oneGuardStruct, i int, next *oneGuardStruct) {
	old := elements[i]
	old.mu.Lock()
	elements[uint(i)].mu.Lock() // +checklocksfail=already locked
	elements[uint(i)] = next
	elements[i].guardedField = 1 // +checklocksfail=invalid field access
	old.mu.Unlock()
}

// The index -1 is not valid, but its conversion to uint8 can be.
func testSliceNarrowUnsignedIndex(elements []*oneGuardStruct, i int8) {
	elements[uint16(i)].mu.Lock()
	elements[uint8(i)].guardedField = 1 // +checklocksfail=invalid field access
	elements[uint16(i)].mu.Unlock()
}

func testMapConstantKey(entries map[string]*oneGuardStruct, next *oneGuardStruct) {
	next.mu.Lock()
	entries["key"] = next
	entries["key"].guardedField = 1
	entries["other"].guardedField = 1 // +checklocksfail=invalid field access
	next.mu.Unlock()
}

func testMapFloatConstantKey(entries map[float64]*oneGuardStruct) {
	entries[0.5].mu.Lock()
	entries[0.5].guardedField = 1
	entries[1.5].guardedField = 1 // +checklocksfail=invalid field access
	entries[0.5].mu.Unlock()
}

// The keys differ, because the comparison of interfaces includes their types.
func testMapInterfaceKey(entries map[any]*oneGuardStruct) {
	old := entries[int(1)]
	old.mu.Lock()
	entries[int64(1)].guardedField = 1 // +checklocksfail=invalid field access
	old.mu.Unlock()
}
