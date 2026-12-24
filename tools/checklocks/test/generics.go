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
	"sync"

	"gvisor.dev/gvisor/tools/checklocks/test/crosspkg"
)

var genericGlobalMu sync.Mutex

type genericValueStruct[T any] struct {
	mu sync.Mutex
	// +checklocks:mu
	value T
}

func (g *genericValueStruct[T]) set(v T) {
	g.mu.Lock()
	g.value = v
	g.mu.Unlock()
}

func (g *genericValueStruct[T]) setUnlocked(v T) {
	g.value = v // +checklocksfail
}

// +checklocks:g.mu
func (g *genericValueStruct[T]) setLocked(v T) {
	g.value = v
}

// genericMapStruct is a minimal reproduction of generic guarded fields.
// See https://github.com/gvisor/gvisor/issues/10372 and #11671.
type genericMapStruct[K comparable] struct {
	mu sync.Mutex
	// +checklocks:mu
	m map[K]struct{}
}

func (g *genericMapStruct[K]) add(k K) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.m[k] = struct{}{}
}

// genericUnlockedWrite should fail: writing without holding the guard.
func genericUnlockedWrite[K comparable](g *genericMapStruct[K], k K) {
	g.m[k] = struct{}{} // +checklocksfail
}

// +checklocks:genericGlobalMu
func genericNeedsGlobalLock[T any](v T) {
	_ = v
}

func genericCallsWithoutLock[T any](v T) {
	genericNeedsGlobalLock(v) // +checklocksfail
}

func genericCallsWithLock[T any](v T) {
	genericGlobalMu.Lock()
	genericNeedsGlobalLock(v)
	genericGlobalMu.Unlock()
}

// crossPkgGenericValid ensures that lock guard facts on generic types imported
// from another package are still found when analyzing a generic use site.
func crossPkgGenericValid[T any](g *crosspkg.GenericGuard[T], v T) {
	g.Mu.Lock()
	g.Value = v
	g.Mu.Unlock()
}

// crossPkgGenericInvalidWrite should fail: writing without holding the guard.
func crossPkgGenericInvalidWrite[T any](g *crosspkg.GenericGuard[T], v T) {
	g.Value = v // +checklocksfail
}

func genericMapEntry[M ~map[int]*oneGuardStruct](entries M, i, j int) {
	entries[i].mu.Lock()
	entries[i].guardedField = 1
	entries[j].guardedField = 1 // +checklocksfail=invalid field access
	if entry, ok := entries[i]; ok {
		entry.guardedField = 2
	}
	entries[i].mu.Unlock()
}

func genericMapEntryReplaced[M ~map[int]*oneGuardStruct](entries M, i int, next *oneGuardStruct) {
	old := entries[i]
	old.mu.Lock()
	entries[i] = next
	if entry, ok := entries[i]; ok {
		entry.guardedField = 1 // +checklocksfail=invalid field access
	}
	old.mu.Unlock()
	next.mu.Lock()
	entries[i].guardedField = 1
	next.mu.Unlock()
}

func genericMapStructEntry[M ~map[int]nestedGuardStruct](entries M, i int, next nestedGuardStruct) {
	old, ok := entries[i]
	if !ok {
		return
	}
	old.ptr.mu.Lock()
	entries[i].ptr.guardedField = 1
	entries[i] = next
	entries[i].ptr.guardedField = 2 // +checklocksfail=invalid field access
	old.ptr.mu.Unlock()
}

type smallUnsigned interface{ ~uint8 | ~uint16 }

func genericIndex[S ~[]*oneGuardStruct, I smallUnsigned](elements S, i I) {
	elements[i].mu.Lock()
	elements[int(i)].guardedField = 1
	elements[uint8(i)].guardedField = 1 // +checklocksfail=invalid field access
	elements[i].mu.Unlock()

	elements[uint8(i)].mu.Lock()
	elements[uint8(i)].guardedField = 1
	elements[uint8(i)].mu.Unlock()
}

func genericKey[I smallUnsigned](entries map[I]*oneGuardStruct, i int) {
	entries[I(i)].mu.Lock()
	entries[I(i)].guardedField = 1
	entries[I(uint8(i))].guardedField = 1 // +checklocksfail=invalid field access
	entries[I(i)].mu.Unlock()
}

// SSA uses another instruction if a conversion can keep the type.
func genericMixedKey[I ~int | ~int8](entries map[int]*oneGuardStruct, i I) {
	entries[int(i)].mu.Lock()
	entries[int(i)].guardedField = 1
	entries[int(uint8(i))].guardedField = 1 // +checklocksfail=invalid field access
	entries[int(i)].mu.Unlock()
}

func genericRoundTripKey[I smallUnsigned](entries map[I]*oneGuardStruct, i I) {
	entries[i].mu.Lock()
	entries[I(int(i))].guardedField = 1
	entries[i].mu.Unlock()
}

func genericDistinctKeys[I, J smallUnsigned](entries map[int]*oneGuardStruct, i int) {
	entries[int(I(i))].mu.Lock()
	entries[int(J(i))].guardedField = 1 // +checklocksfail=invalid field access
	entries[int(I(i))].mu.Unlock()
}

func genericBytes[B ~[]byte](entries map[byte]*oneGuardStruct, s string) {
	first, second := B(s), B(s)
	first[0]++
	old := entries[first[0]]
	old.mu.Lock()
	entries[second[0]].guardedField = 1 // +checklocksfail=invalid field access
	old.mu.Unlock()
}

func genericArrayReplaced[A ~[2]*oneGuardStruct](elements, next A, i int) {
	old := elements[i]
	old.mu.Lock()
	elements = next
	elements[i].guardedField = 1 // +checklocksfail=invalid field access
	old.mu.Unlock()
}

func genericArrayKey[K ~[2]int](entries map[K]*oneGuardStruct, key K) {
	old := entries[key]
	old.mu.Lock()
	key[0]++
	entries[key].guardedField = 1 // +checklocksfail=invalid field access
	old.mu.Unlock()
}
