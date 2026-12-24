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

	"gvisor.dev/gvisor/tools/checklocks/test/crosspkg"
)

func testImportedReceiverLock(g, other *crosspkg.GenericGuard[int]) {
	g.WithMu(func() {
		g.Value = 1
		other.Value = 2 // +checklocksfail=invalid field access
	})
	g.Value = 3 // +checklocksfail=invalid field access
}

func testImportedNonGenericReceiver(g *crosspkg.ReceiverGuard) {
	g.WithMu(func() { g.Value = 1 })
	g.Value = 2 // +checklocksfail=invalid field access
}

func testImportedReadLock(g *crosspkg.ReadAnyGuard[int]) {
	g.WithRead(func() {
		_ = g.Value
		g.Value = 1 // +checklocksfail=invalid field access, Mu|invalid field access, OtherMu
	})
}

func testReceiverLockCallbackUnlocks(g *crosspkg.ReceiverGuard) {
	g.WithMu(func() { g.Mu.Unlock() }) // +checklocksfail=callback must preserve held locks
}

func testReceiverLockAlreadyHeld(g *crosspkg.ReceiverGuard) {
	g.Mu.Lock()
	g.WithMu(func() {}) // +checklocksfail=must not hold g.Mu
	g.WithMu(func() {}) // +checklocksforce
	g.Mu.Unlock()
}

func testDeferredFunctionIsNotMutexMethod(g *crosspkg.GenericGuard[int]) {
	g.WithDeferredFunction(func() {
		g.Value = 1 // +checklocksfail=invalid field access
	})
	g.Mu.Unlock()
}

// +checklocksignore
func ignoredCallbackHelper(fn func()) { fn() }

func testIgnoredHelperChecksCallback(tc *oneGuardStruct) {
	ignoredCallbackHelper(func() { tc.guardedField = 1 }) // +checklocksfail=invalid field access
}

// +checklocks:tc.mu
func (tc *oneGuardStruct) matches(i int) bool {
	return tc.guardedField == i
}

func forwardAny[T any](values []T, pred func(T) bool) bool {
	return crosspkg.Any(pred, values)
}

func testBoundPredicate(tc *oneGuardStruct, values []int) {
	tc.mu.Lock()
	slices.ContainsFunc(values, tc.matches)
	forwardAny(values, tc.matches)
	tc.mu.Unlock()
	slices.ContainsFunc(values, tc.matches) // +checklocksfail=must hold tc.mu
}

// SortFunc writes to the slice, so it is not known to only call its callback.
func testMapEntryPredicate(entries map[int]*oneGuardStruct, key int, values []int) {
	entries[key].mu.Lock()
	slices.ContainsFunc(values, entries[key].matches)
	entries[key].mu.Unlock()
}

func testMapWriteInCallback(entries map[int]*oneGuardStruct, key int, next *oneGuardStruct) {
	old := entries[key]
	old.mu.Lock()
	yieldOnce(func() bool {
		old.guardedField = 1
		entries[key] = next
		entries[key].guardedField = 1 // +checklocksfail=invalid field access
		return true
	})
	old.mu.Unlock()
}

func testMapWriteBeforeCallback(entries map[int]*oneGuardStruct, key int, next *oneGuardStruct) {
	old := entries[key]
	old.mu.Lock()
	entries[key] = next
	yieldOnce(func() bool {
		entries[key].guardedField = 1 // +checklocksfail=invalid field access
		return true
	})
	old.mu.Unlock()
}

func testUnprovenHelper(tc *oneGuardStruct, values []int) {
	tc.mu.Lock()
	slices.SortFunc(values, func(a, b int) int {
		return (a - b) * tc.guardedField // +checklocksfail=invalid field access
	})
	tc.mu.Unlock()
}

// MinFunc panics if the slice is empty.
func testPanickingHelper(tc *oneGuardStruct, values []int) {
	tc.mu.Lock()
	slices.MinFunc(values, func(a, b int) int { return (a - b) * tc.guardedField })
	tc.mu.Unlock()
}

func testCallbackModes(tc *oneReadGuardStruct, values []int) {
	tc.mu.RLock()
	slices.IndexFunc(values, func(i int) bool {
		tc.guardedField = i // +checklocksfail=invalid field access
		return true
	})
	tc.mu.RUnlock()
}

func testChangesCallbackLock(tc *oneGuardStruct, xs []int) {
	tc.mu.Lock()
	slices.ContainsFunc(xs, func(i int) bool { // +checklocksfail=callback must preserve held locks
		tc.mu.Unlock()
		return i > 0
	})
	tc.mu.Unlock()
}

func yieldOnce(yield func() bool) { yield() }

func testChangesRangeBodyLock(tc *oneGuardStruct) {
	tc.mu.Lock()
	for range yieldOnce { // +checklocksfail=callback must preserve held locks
		tc.mu.Unlock()
	}
	tc.mu.Unlock()
}

func testCallbackPointer(tc, other *oneGuardStruct, xs []int) {
	p := tc
	tc.mu.Lock()
	slices.ContainsFunc(xs, func(i int) bool {
		read := p.guardedField // +checklocksfail=invalid field access
		p = other
		return read == i
	})
	tc.mu.Unlock()
}

func (s *nestedGuardStruct) selectEntry(next *oneGuardStruct) {
	s.ptr = next
}

func (s *nestedGuardStruct) selectAndRun(next *oneGuardStruct, fn func()) {
	s.selectEntry(next)
	fn()
}

func testOpaqueCallCannotBorrowGuard(s *nestedGuardStruct, first, next *oneGuardStruct) {
	s.ptr = first
	first.mu.Lock()
	s.selectAndRun(next, func() {
		s.ptr.guardedField = 1 // +checklocksfail=invalid field access
	})
	first.mu.Unlock()
}

func invokeBoth(first, second func()) {
	first()
	second()
}

func testOtherCallback(tc *oneGuardStruct) {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	invokeBoth(func() {}, func() {
		tc.guardedField = 1 // +checklocksfail=invalid field access
	})
}

func testCallbackBranch(extra *oneGuardStruct, values []int) {
	slices.ContainsFunc(values, func(i int) bool { // +checklocksfail=incompatible return states
		if i == 0 {
			extra.mu.Lock()
			return true
		}
		return false
	})
}

func callAndReturnOther(invoke, keep func()) func() {
	invoke()
	return keep
}

func testSameClosureEscapes(tc *oneGuardStruct) func() {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	fn := func() { tc.guardedField = 1 } // +checklocksfail=invalid field access
	return callAndReturnOther(fn, fn)
}

// +checklocks:globalMu
func guardedPredicate(i int) bool { return standaloneGlobal == i }

// +checklocksrelease:globalMu
func releasePredicate(i int) bool {
	globalMu.Unlock()
	return i > 0
}

// +checklocks:x.mu
func guardedElement(x *oneGuardStruct) bool { return x.guardedField != 0 }

// +checklocksacquire:globalMu
func acquirePredicate(i int) bool {
	globalMu.Lock()
	return i > 0
}

// The requirements of a named function are not checked here. The second call is
// valid after the first one, but the analyzer does not follow that.
func testNamedPredicate() {
	slices.ContainsFunc([]int{1}, acquirePredicate)
	slices.ContainsFunc([]int{1}, guardedPredicate)
	slices.ContainsFunc([]int{1}, releasePredicate)
}

// +checklocksexclude:x.mu
func lockingElement(x *oneGuardStruct) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.guardedField != 0
}

func testNamedElementPredicate(tc *oneGuardStruct) {
	tc.mu.Lock()
	slices.ContainsFunc([]*oneGuardStruct{tc}, guardedElement)
	tc.mu.Unlock()
	slices.ContainsFunc([]*oneGuardStruct{tc}, lockingElement)
}

// +checklocks:s.val.mu
// +checklocks:x.mu
func (s *nestedGuardStruct) guardedPair(x *oneGuardStruct) bool {
	return x.guardedField == s.val.guardedField
}

func testBoundElementPredicate(s *nestedGuardStruct, tc *oneGuardStruct) {
	match := s.guardedPair
	s.val.mu.Lock()
	match(tc) // +checklocksfail=must hold x.mu
	tc.mu.Lock()
	match(tc)
	slices.ContainsFunc([]*oneGuardStruct{tc}, s.guardedPair)
	s.val.mu.Unlock()
	slices.ContainsFunc([]*oneGuardStruct{tc}, s.guardedPair) // +checklocksfail=must hold s.val.mu
	tc.mu.Unlock()
}

// An ignored caller may pass a guarded predicate or read the field in a closure.
//
// +checklocksignore
func testIgnoredCallbacks(elements []*oneGuardStruct) {
	slices.ContainsFunc(elements, guardedElement)
	slices.ContainsFunc(elements, func(x *oneGuardStruct) bool { return x.guardedField != 0 })
}

// +checklocksrelease:globalMu
func unlockBeforeYield(yield func(int) bool) {
	globalMu.Unlock()
	if yield(2) {
		yield(1)
	}
}

// +checklocksrelease:globalMu
func testSortedFunc(order int) []int {
	// SortedFunc collects the entire sequence before it calls the comparator.
	// Checklocks cannot infer the iterator's unlock through SortedFunc.
	return slices.SortedFunc(unlockBeforeYield, func(a, b int) int { // +checklocksfail=return with unexpected locks held
		if otherStruct.guardedField1 == order { // +checklocksfail=invalid field access
			return b - a
		}
		return a - b
	})
}

func testCallbackReportsOnce(h *nestedGuardStruct, xs []int) bool {
	return slices.ContainsFunc(xs, func(i int) bool {
		return h.ptr.guardedField == i // +checklocksfail=invalid field access
	})
}

// +checklocks:p.mu
// +checklocksexclude:p.secondMu
func requireCallbackLocks(p *twoLocksDoubleGuardStruct) {}

func testCallbackDistinctFailures(tc, other *twoLocksDoubleGuardStruct, xs []int) {
	p := tc
	tc.mu.Lock()
	tc.secondMu.Lock()
	slices.ContainsFunc(xs, func(i int) bool {
		// A later invocation uses other, for which neither lock is held.
		requireCallbackLocks(p) // +checklocksfail=must hold p.mu
		p = other
		return false
	})
	tc.secondMu.Unlock()
	tc.mu.Unlock()
}

func testCallbackDistinctGuards(tc, other *twoLocksDoubleGuardStruct, xs []int) {
	p := tc
	tc.mu.Lock()
	slices.ContainsFunc(xs, func(i int) bool {
		// Both locks are missing for other in later invocations.
		v := p.doubleGuardedField // +checklocksfail=invalid field access, secondMu|invalid field access, mu
		p = other
		return v == i
	})
	tc.mu.Unlock()
}

// Both paths lock the same object.
//
// +checklocksacquire:tc.ptr.mu
func testCallbackWriteBeforeAcquire(tc *nestedGuardStruct, xs []int, cond bool) {
	last := 0
	slices.ContainsFunc(xs, func(i int) bool {
		last = i
		return false
	})
	if cond {
		tc.ptr.mu.Lock()
		tc.ptr.guardedField = last
		return
	}
	tc.ptr.mu.Lock()
}

// A callback does not change what the caller knows.
//
// +checklocksacquire:tc.ptr.mu
func testCallbackInBranchBeforeAcquire(tc *nestedGuardStruct, xs []int, cond bool) int {
	last := 0
	if !cond {
		slices.ContainsFunc(xs, func(i int) bool {
			last = i
			return false
		})
	}
	tc.ptr.mu.Lock()
	return last
}

// +checklocksacquire:tc.ptr.mu
func testCallbackInLoopBeforeAcquire(
	tc *nestedGuardStruct,
	g *crosspkg.ReceiverGuard,
	last *int,
) {
	for range 3 {
		g.WithMu(func() { *last = 1 })
	}
	tc.ptr.mu.Lock()
}

// Another callback can replace the object before a callback uses it.
func testCallbacksShareVariable(tc, other *oneGuardStruct, s *nestedGuardStruct, xs []int) {
	p := tc
	tc.mu.Lock()
	callClosure(func() { p = other })
	callClosure(func() { p.guardedField = 1 }) // +checklocksfail=invalid field access
	callClosure(func() {
		callClosure(func() { p = other })
		p.guardedField = 1 // +checklocksfail=invalid field access
	})
	callClosure(func() {
		p.mu.Lock()
		p.guardedField = 1
		p.mu.Unlock()
	})
	tc.mu.Unlock()

	// No closure replaces s.
	s.val.mu.Lock()
	callClosure(func() { s.val.guardedField = 1 })
	s.val.mu.Unlock()

	s.ptr.mu.Lock()
	for range xs {
		callClosure(func() { s.ptr.guardedField = 1 }) // +checklocksfail=invalid field access
		callClosure(func() { s.ptr = other })
	}
	s.ptr.mu.Unlock()
}

func testNestedCallbacksShareVariable(tc, other *oneGuardStruct) func() {
	p := tc
	return func() {
		tc.mu.Lock()
		callClosure(func() { p = other })
		callClosure(func() { p.guardedField = 1 }) // +checklocksfail=invalid field access
		tc.mu.Unlock()
	}
}

func testCallbacksShareElement(entries []*oneGuardStruct, i int, other *oneGuardStruct) {
	entries[i].mu.Lock()
	callClosure(func() { entries[0] = other })
	callClosure(func() { entries[i].guardedField = 1 }) // +checklocksfail=invalid field access
	entries[i].mu.Unlock()
}

func testCallbacksShareIndex(entries []*oneGuardStruct, i int) {
	old := entries[i]
	old.mu.Lock()
	callClosure(func() { i++ })
	callClosure(func() { entries[i].guardedField = 1 }) // +checklocksfail=invalid field access
	old.mu.Unlock()
}

func testNestedCallbackWrites(tc, other *oneGuardStruct) {
	tc.mu.Lock()
	callClosure(func() {
		p := tc
		callClosure(func() { p = other })
		p.guardedField = 1 // +checklocksfail=invalid field access
	})
	callClosure(func() {
		p := tc
		callClosure(func() { p = other })
		p.mu.Lock()
		p.guardedField = 1
		p.mu.Unlock()
	})
	tc.mu.Unlock()
}

func testCallbackUsesCopy(s *nestedGuardStruct, other *oneGuardStruct) {
	old := s.ptr
	old.mu.Lock()
	callClosure(func() { s.ptr = other })
	current := s.ptr
	callClosure(func() { current.guardedField = 1 }) // +checklocksfail=invalid field access
	callClosure(func() {
		current.mu.Lock()
		current.guardedField = 1
		current.mu.Unlock()
	})
	old.mu.Unlock()
}

func testSiblingClosureWrites(tc, other *oneGuardStruct) (func(), func()) {
	p := tc
	set := func() { p = other }
	return func() {
		p.mu.Lock()
		old := p
		set()
		callClosure(func() { p.guardedField = 1 }) // +checklocksfail=invalid field access
		old.mu.Unlock()
	}, set
}

// Each callback is valid without the caller's locks.
func testCallbacksValidAlone(tc, other *nestedGuardStruct, xs []int, last *int) {
	old := tc.ptr
	old.mu.Lock()
	callClosure(func() { tc.ptr = other.ptr })
	current := tc.ptr
	callClosure(func() {
		current.mu.Lock()
		slices.ContainsFunc(xs, func(i int) bool {
			*last = i
			return false
		})
		current.guardedField = 1
		current.mu.Unlock()
	})
	old.mu.Unlock()
}

func testBoundPredicateOfReplacedObject(s *nestedGuardStruct, other *oneGuardStruct, xs []int) {
	old := s.ptr
	old.mu.Lock()
	callClosure(func() { s.ptr = other })
	slices.ContainsFunc(xs, s.ptr.matches) // +checklocksfail=must hold tc.mu
	old.mu.Unlock()
}
