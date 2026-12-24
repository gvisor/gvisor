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

import "slices"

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
