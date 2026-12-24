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

func testReceiverLockCallsOnce(g *crosspkg.ReceiverGuard, tc, next *oneGuardStruct) {
	p := tc
	tc.mu.Lock()
	g.WithMu(func() {
		p.guardedField = 1
		p = next
	})
	p.guardedField = 2 // +checklocksfail=invalid field access
	tc.mu.Unlock()
}

func testReceiverLockCallbackSelects(g *crosspkg.ReceiverGuard, tc, next *oneGuardStruct) {
	p := tc
	next.mu.Lock()
	g.WithMu(func() { p = next })
	p.guardedField = 1
	next.mu.Unlock()
}

func testReceiverLockAlreadyHeld(g *crosspkg.ReceiverGuard) {
	g.Mu.Lock()
	g.WithMu(func() {}) // +checklocksfail=already locked|must not hold g.Mu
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
	p.guardedField = 1 // +checklocksfail=invalid field access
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

func testNamedPredicate(values []int, elements []*oneGuardStruct, other *oneGuardStruct) {
	globalMu.Lock()
	slices.ContainsFunc(values, guardedPredicate)
	slices.ContainsFunc(values, releasePredicate) // +checklocksfail=callback must preserve held locks
	globalMu.Unlock()
	slices.ContainsFunc(values, guardedPredicate) // +checklocksfail=must hold globalMu

	other.mu.Lock()
	slices.ContainsFunc(elements, guardedElement) // +checklocksfail=field x.mu cannot be resolved
	other.mu.Unlock()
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
		// The first invocation holds both locks. A later invocation may use
		// other, for which neither lock is held.
		requireCallbackLocks(p) // +checklocksfail=must not hold p.secondMu|must hold p.mu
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
		// secondMu is missing for tc in the first invocation, and both locks
		// for other in later ones.
		v := p.doubleGuardedField // +checklocksfail=invalid field access, secondMu|invalid field access, secondMu|invalid field access, mu
		p = other
		return v == i
	})
	tc.mu.Unlock()
}

// testLoopDistinctGuards is testCallbackDistinctGuards with a loop.
func testLoopDistinctGuards(tc, other *twoLocksDoubleGuardStruct, xs []int) {
	p := tc
	current := &p
	tc.mu.Lock()
	for i := range xs {
		(*current).doubleGuardedField = i // +checklocksfail=invalid field access, secondMu|invalid field access, secondMu|invalid field access, mu
		*current = other
	}
	tc.mu.Unlock()
}

// A loop that only reads is not visited again, so it reports a failure once.
func testLoopReportsOnce(h *nestedGuardStruct, xs []int) bool {
	for i := range xs {
		if h.ptr.guardedField == i { // +checklocksfail=invalid field access
			return true
		}
	}
	return false
}
