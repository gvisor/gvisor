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
	"sync"

	gsync "gvisor.dev/gvisor/pkg/sync"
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
	g.WithMu(func() { g.Mu.Unlock() }) // +checklocksfail=already unlocked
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

// The second lookup can find another object, so the callback needs a variable.
func testMapEntryPredicate(entries map[int]*oneGuardStruct, key int, values []int) {
	entries[key].mu.Lock()
	slices.ContainsFunc(values, entries[key].matches) // +checklocksfail=must hold tc.mu
	entries[key].mu.Unlock()

	entry := entries[key]
	entry.mu.Lock()
	slices.ContainsFunc(values, entry.matches)
	entry.mu.Unlock()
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

func testMapWriteBeforeCapture(
	entries map[int]*oneGuardStruct,
	key int,
	next *oneGuardStruct,
	values []int,
) {
	old := entries[key]
	old.mu.Lock()
	entries[key] = next
	current := entries[key]
	yieldOnce(func() bool {
		current.guardedField = 1 // +checklocksfail=invalid field access
		return true
	})
	slices.ContainsFunc(values, entries[key].matches) // +checklocksfail=must hold
	old.mu.Unlock()
}

func testMapWriteBeforeFieldCapture(
	entries map[int]*nestedGuardStruct,
	key int,
	next *nestedGuardStruct,
) {
	old := entries[key].ptr
	old.mu.Lock()
	entries[key] = next
	current := entries[key].ptr
	yieldOnce(func() bool {
		current.guardedField = 1 // +checklocksfail=invalid field access
		return true
	})
	old.mu.Unlock()
}

func testMapWriteInDirectCall(entries map[int]*oneGuardStruct, key int, next *oneGuardStruct) {
	old := entries[key]
	old.mu.Lock()
	func() { entries[key] = next }()
	current := entries[key]
	yieldOnce(func() bool {
		current.guardedField = 1 // +checklocksfail=invalid field access
		return true
	})
	old.mu.Unlock()
}

func testMapWriteKeepsOldEntry(
	entries map[int]*oneGuardStruct,
	key int,
	next *oneGuardStruct,
	values []int,
) {
	old := entries[key]
	old.mu.Lock()
	entries[key] = next
	yieldOnce(func() bool {
		old.guardedField = 1
		return true
	})
	slices.ContainsFunc(values, old.matches)
	old.mu.Unlock()
}

func testOtherMapWrite(entries map[int]*oneGuardStruct, seen map[int]bool, key int) {
	entries[key].mu.Lock()
	seen[key] = true
	entry := entries[key]
	yieldOnce(func() bool {
		entry.guardedField = 1 // +checklocksfail=invalid field access
		return true
	})
	entries[key].mu.Unlock()
}

func testBoundMethodEscapes(tc *oneGuardStruct, values []int) func(int) bool {
	pred := tc.matches // +checklocksfail=must hold tc.mu
	slices.ContainsFunc(values, pred)
	return pred
}

func testBoundMethodRunsLater(tc *oneGuardStruct, values []int) {
	pred := tc.matches // +checklocksfail=must hold tc.mu
	slices.ContainsFunc(values, pred)
	go pred(1)
}

func testBoundMethodInGoCall(tc *oneGuardStruct, values []int) {
	tc.mu.Lock()
	go slices.ContainsFunc(values, tc.matches) // +checklocksfail=must hold tc.mu
	tc.mu.Unlock()
}

func testBoundMethodInDeferredCall(tc *oneGuardStruct, values []int) {
	tc.mu.Lock()
	defer slices.ContainsFunc(values, tc.matches) // +checklocksfail=must hold tc.mu
	tc.mu.Unlock()
}

// The report has no position, so nogo does not show it.
func testBoundMethodOnlyEscapes(tc *oneGuardStruct) func(int) bool {
	return tc.matches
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
	slices.ContainsFunc(xs, func(i int) bool {
		tc.mu.Unlock() // +checklocksfail=already unlocked
		return i > 0
	})
	tc.mu.Unlock()
}

func yieldOnce(yield func() bool) { yield() }

func testChangesRangeBodyLock(tc *oneGuardStruct) {
	tc.mu.Lock()
	for range yieldOnce {
		tc.mu.Unlock() // +checklocksfail=already unlocked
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
			return true // +checklocksfail=return with unexpected locks held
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

func returnOtherAndCall(keep, invoke func()) func() {
	invoke()
	return keep
}

func forwardAndReturn(fn func()) func() { return callAndReturnOther(fn, fn) }

func testReturnedClosures(tc *oneGuardStruct) (func(), func()) {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	fn := func() { tc.guardedField = 1 } // +checklocksfail=invalid field access
	return returnOtherAndCall(fn, fn),
		forwardAndReturn(func() { tc.guardedField = 1 }) // +checklocksfail=invalid field access
}

func testCallbackAlsoEscapes(tc *oneGuardStruct) func() {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	fn := func() { tc.guardedField = 1 } // +checklocksfail=invalid field access
	callClosure(fn)
	return fn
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
	// The caller does not know which x the helper supplies.
	slices.ContainsFunc([]*oneGuardStruct{tc}, s.guardedPair) // +checklocksfail=must hold x.mu
	s.val.mu.Unlock()
	slices.ContainsFunc([]*oneGuardStruct{tc}, s.guardedPair) // +checklocksfail=must hold s.val.mu|must hold x.mu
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

// Each case below replaces an object after the caller locks it.

func runLocked(g *crosspkg.ReceiverGuard, fn func()) {
	g.Mu.Lock()
	fn()
	g.Mu.Unlock()
}

func testReplacedByWrapperCallback(
	g *crosspkg.ReceiverGuard,
	s *nestedGuardStruct,
	other *oneGuardStruct,
) {
	old := s.ptr
	old.mu.Lock()
	callClosure(func() {
		g.WithMu(func() { s.ptr = other })
		s.ptr.guardedField = 1 // +checklocksfail=invalid field access
		current := s.ptr
		callClosure(func() { current.guardedField = 1 }) // +checklocksfail=invalid field access
		old.guardedField = 1
	})
	old.mu.Unlock()
}

func testReplacedByUnprovenHelper(g *crosspkg.ReceiverGuard, tc, other *oneGuardStruct) {
	p := tc
	tc.mu.Lock()
	runLocked(g, func() { p = other })
	callClosure(func() { p.guardedField = 1 }) // +checklocksfail=invalid field access
	tc.mu.Unlock()
}

func testReplacedByFunctionValue(tc, other *oneGuardStruct) {
	p := tc
	fns := []func(){func() { p = other }}
	tc.mu.Lock()
	fns[0]()
	callClosure(func() { p.guardedField = 1 }) // +checklocksfail=invalid field access
	tc.mu.Unlock()
}

func testReplacedByRangeBody(tc, other *oneGuardStruct) {
	p := tc
	tc.mu.Lock()
	for range yieldOnce {
		p = other
	}
	callClosure(func() { p.guardedField = 1 }) // +checklocksfail=invalid field access
	tc.mu.Unlock()
}

func testReplacedByDefer(tc, other *oneGuardStruct) {
	p := tc
	tc.mu.Lock()
	callClosure(func() {
		func() {
			defer func() { p = other }()
		}()
		p.guardedField = 1 // +checklocksfail=invalid field access
	})
	tc.mu.Unlock()
}

func testReplacedAgain(s *nestedGuardStruct, second, third *oneGuardStruct) {
	first := s.ptr
	first.mu.Lock()
	callClosure(func() { s.ptr = second })
	current := s.ptr
	s.ptr = third
	callClosure(func() { current.guardedField = 1 }) // +checklocksfail=invalid field access
	callClosure(func() { first.guardedField = 1 })
	first.mu.Unlock()
}

func testReplacedStruct(s *closurePointerGuard, replacement closurePointerGuard) {
	old := s.child
	old.mu.Lock()
	callClosure(func() { *s = replacement })
	current := s.child
	callClosure(func() { current.guardedField = 1 }) // +checklocksfail=invalid field access
	callClosure(func() { s.guarded = 1 })            // +checklocksfail=invalid field access
	old.mu.Unlock()
}

func testReplacedGenericMapEntry[M ~map[int]*oneGuardStruct](m M, i int, next *oneGuardStruct) {
	old := m[i]
	old.mu.Lock()
	m[i] = next
	current := m[i]
	callClosure(func() { current.guardedField = 1 }) // +checklocksfail=invalid field access
	callClosure(func() { old.guardedField = 1 })
	old.mu.Unlock()
}

func nextGuard() *oneGuardStruct { return new(oneGuardStruct) }

var callbackGlobal *oneGuardStruct // +checklocksignore: its own mutex cannot guard it.

// +checklocks:callbackGlobal.mu
func requireCallbackGlobal() {}

// +checklocks:callbackGlobal.mu
func testReplacedGlobalPointer(next *oneGuardStruct) {
	callbackGlobal = next
	callClosure(func() { requireCallbackGlobal() }) // +checklocksfail=must hold callbackGlobal.mu
}

func testSwappedVariables() {
	var p, q *oneGuardStruct
	p, q = q, p
	fn := func() { _, _ = p, q }
	fn()
	p.mu.Lock()
	callClosure(func() { p.guardedField = 1 }) // +checklocksfail=invalid field access
	p.mu.Unlock()
}

// One instruction gives a different object each time that it runs.
func testRepeatedInstruction(entries map[int]*oneGuardStruct, i int) { // +checklocksfail=return with unexpected locks held
	visit := func(lock bool) {
		entry := entries[i]
		if lock {
			entry.mu.Lock()
		}
		callClosure(func() { entry.guardedField = 1 }) // +checklocksfail=invalid field access
	}
	visit(true)
	entries[i] = nextGuard()
	visit(false)
}

// The direct call leaves p locked. The callback has another p.
func testRepeatedCallbackInstruction() { // +checklocksfail=return with unexpected locks held
	visit := func() { // +checklocksfail=return with unexpected locks held
		p := nextGuard()
		p.guardedField = 1 // +checklocksfail=invalid field access|invalid field access
		p.mu.Lock()
	}
	visit()
	callClosure(visit)
}

func testLoopChangesLocks(tc *oneGuardStruct) {
	tc.mu.Lock()
	for {
		callClosure(func() { tc.guardedField = 1 }) // +checklocksfail=invalid field access
		tc.mu.Unlock()
	}
}

func testLoopBalancesLocks(xs []*oneGuardStruct, tc *oneGuardStruct) {
	tc.mu.Lock()
	for _, x := range xs {
		x.mu.Lock()
		callClosure(func() {
			x.guardedField = 1
			tc.guardedField = 1
		})
		x.mu.Unlock()
	}
	tc.mu.Unlock()
}

func testLoopAssignsVariable(tc, other *oneGuardStruct) {
	var p *oneGuardStruct
	for _, x := range []*oneGuardStruct{tc, other} {
		p = x
		x.mu.Lock()
		callClosure(func() { p.guardedField = 1 }) // +checklocksfail=invalid field access
		x.mu.Unlock()
	}
}

// Each deferred closure has its own p, and only the last one is locked.
func testDeferInLoop(done func() bool) { // +checklocksfail=return with unexpected locks held
	for {
		p := nextGuard()
		defer func() {
			callClosure(func() { p.guardedField = 1 }) // +checklocksfail=invalid field access
		}()
		if done() {
			p.mu.Lock()
			break
		}
	}
}

func testCallbackInDefer(tc *oneGuardStruct) {
	tc.mu.Lock()
	defer func() {
		callClosure(func() { tc.guardedField = 1 })
		tc.mu.Unlock()
	}()
}

func testLockedByOtherPointer(a, b *nestedGuardStruct, cond bool) {
	p, q := a.ptr, a.ptr
	if cond {
		p.mu.Lock()
	} else {
		q.mu.Lock()
	}
	callClosure(func() { p.guardedField = 1 }) // +checklocksfail=invalid field access
	p.mu.Unlock()
}

func testCallbackHasTwoCallers(tc *oneGuardStruct) {
	fn := func() { tc.guardedField = 1 } // +checklocksfail=invalid field access
	tc.mu.Lock()
	callClosure(fn)
	tc.mu.Unlock()
	callClosure(fn)
}

func testCallbackHasTwoLockedCallers(tc *oneReadGuardStruct) {
	read := func() { _ = tc.guardedField }
	write := func() { tc.guardedField = 1 } // +checklocksfail=invalid field access
	tc.mu.Lock()
	callClosure(read)
	callClosure(write)
	tc.mu.Unlock()
	tc.mu.RLock()
	callClosure(read)
	callClosure(write)
	tc.mu.RUnlock()
}

func testNestedCallbacks(tc *oneGuardStruct, g *crosspkg.ReceiverGuard) {
	tc.mu.Lock()
	g.WithMu(func() {
		callClosure(func() {
			tc.guardedField = 1
			g.Value = 1
			go func() {
				tc.guardedField = 1 // +checklocksfail=invalid field access
			}()
		})
	})
	tc.mu.Unlock()
}

func testGlobalCallback() {
	globalMu.Lock()
	callClosure(func() { standaloneGlobal = 1 })
	globalMu.Unlock()
	callClosure(func() { standaloneGlobal = 1 }) // +checklocksfail=invalid field access
}

func testLocalStructCallback() {
	var tc oneGuardStruct
	tc.mu.Lock()
	callClosure(func() { tc.guardedField = 1 })
	tc.mu.Unlock()
	callClosure(func() { tc.guardedField = 1 }) // +checklocksfail=invalid field access
}

// +checklocksacquire:tc.mu
func lockedGuard() (tc *oneGuardStruct, ok bool) {
	tc = nextGuard()
	tc.mu.Lock()
	return tc, true
}

func testAcquiredResult() {
	tc, _ := lockedGuard()
	callClosure(func() { tc.guardedField = 1 })
	tc.mu.Unlock()
}

// +checklocksacquire:x.mu
func (tc *oneGuardStruct) lockElement(x *oneGuardStruct) bool { // +checklocksfail=return with unexpected locks held
	x.mu.Lock()
	return true
}

// ContainsFunc would lock an element and leave it locked.
func testCallbackAcquiresElement(tc *oneGuardStruct, elements []*oneGuardStruct) {
	slices.ContainsFunc(elements, tc.lockElement)
}

const debugCallbacks = false

// checklocks does not analyze an unreachable call of a bound method.
func testUnreachableBoundMethod(tc *oneGuardStruct) {
	matches := tc.matches
	if debugCallbacks {
		matches(1)
	}
}

// +checklocksrelease:tc.mu
// +checklocksignore
func releaseIgnored(tc *oneGuardStruct) { tc.mu.Unlock() }

// A callback borrows nothing if it releases a lock, also without a report.
func testCallbackReleases(tc *oneGuardStruct, cond bool) {
	tc.mu.Lock()
	callClosure(func() {
		releaseIgnored(tc)
		tc.guardedField = 1 // +checklocksfail=invalid field access
	})
	callClosure(func() {
		if cond {
			tc.mu.Unlock() // +checklocksforce
		}
		// Both paths are checked.
		tc.guardedField = 1 // +checklocksfail=invalid field access|invalid field access
	})
	callClosure(func() {
		tc.mu.Unlock()      // +checklocksignore
		tc.guardedField = 1 // +checklocksfail=invalid field access
	})
	tc.mu.Unlock()
}

// +checklocksignore
func testIgnoredUnreachableCallback(tc *oneGuardStruct) {
	fn := func() { tc.guardedField = 1 }
	if debugCallbacks {
		callClosure(fn)
	}
}

// +checklocks:tc.mu
// +checklocksignore
func requireIgnored(tc *oneGuardStruct) {}

func testCallbackForcesLock(tc *oneGuardStruct) {
	tc.mu.Lock()
	callClosure(func() {
		requireIgnored(tc)
		tc.mu.Unlock()
		tc.guardedField = 1 // +checklocksfail=invalid field access
	})
	callClosure(func() {
		tc.guardedField = 1 // +checklocksforce
		tc.mu.Unlock()
		tc.guardedField = 1 // +checklocksfail=invalid field access
	})
	tc.mu.Unlock()
}

type downgradeGuard struct {
	mu gsync.RWMutex
	// +checklocks:mu
	guardedField int
}

func testCallbackDowngrades(tc *downgradeGuard) {
	tc.mu.Lock()
	callClosure(func() {
		tc.mu.DowngradeLock() // +checklocksforce
		tc.guardedField = 1   // +checklocksfail=invalid field access
	})
	tc.mu.Unlock()
}

func testCallbackAfterWrongUnlock(tc *oneReadGuardStruct) {
	tc.mu.RLock()
	tc.mu.Unlock()                              // +checklocksforce
	callClosure(func() { _ = tc.guardedField }) // +checklocksfail=invalid field access
	tc.mu.RUnlock()
}

// The second check of a callback that releases a lock must not count accesses.
type callbackRecheckStruct struct {
	mu    sync.Mutex
	field int
}

func testRecheckedCallbackCountsOnce(tc *callbackRecheckStruct, other *oneGuardStruct) {
	other.mu.Lock()
	callClosure(func() {
		releaseIgnored(other)
		tc.mu.Lock()
		tc.field = 1
		tc.field = 2
		tc.field = 3
		tc.field = 4
		tc.field = 5
		tc.mu.Unlock()
	})
	other.mu.Unlock()
	tc.field = 6
}

type callbackInferredStruct struct {
	mu sync.Mutex

	// The lock is held in 9 of the 10 accesses.
	field int // +checklocksfail=may require checklocks annotation for mu
}

func testCallbackCountsOnce(tc *callbackInferredStruct) func() {
	tc.mu.Lock()
	tc.field++
	tc.field++
	tc.field++
	tc.field++
	tc.field++
	tc.field++
	tc.field++
	tc.field++
	tc.field++
	tc.mu.Unlock()
	fn := func() { tc.field = 10 }
	return callAndReturnOther(fn, fn)
}

// Each level must be checked once: a second check would report the access again,
// and the number of checks would double with each level.
func testNestedCallbacksReportOnce(tc *oneGuardStruct) {
	callClosure(func() {
		callClosure(func() {
			callClosure(func() {
				tc.guardedField = 1 // +checklocksfail=invalid field access
			})
		})
	})
}
