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

package checklocks

import (
	"fmt"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// A callbackSlot is the index of the only function parameter a helper calls.
// Apart from invoking or forwarding that parameter, the helper only reads
// data. In particular it cannot save the callback or release a caller's lock.
type callbackSlot int

func (*callbackSlot) AFact() {}

// callbackLock describes a method that only locks this field of its receiver,
// defers the matching unlock, and calls its only parameter.
type callbackLock struct {
	Field     int
	Exclusive bool
}

func (*callbackLock) AFact() {}

func (pc *passContext) receiverCallbackLock(fn *ssa.Function) *callbackLock {
	if fn == nil || fn.Parent() != nil || fn.Signature.Recv() == nil {
		return nil
	}
	// Generic instances retain the declaration's field indices.
	if origin := fn.Origin(); origin != nil {
		fn = origin
	}
	obj, ok := fn.Object().(*types.Func)
	if !ok {
		return nil
	}
	if obj.Pkg() != pc.pass.Pkg {
		var fact callbackLock
		if pc.pass.ImportObjectFact(obj.Origin(), &fact) {
			return &fact
		}
		return nil
	}
	if len(fn.Params) != 2 || len(fn.Blocks) == 0 {
		return nil
	}
	// If the first block returns, the only other one is for recovery.
	instrs := fn.Blocks[0].Instrs
	if len(instrs) != 7 {
		return nil
	}
	lockField, ok0 := instrs[0].(*ssa.FieldAddr)
	lock, ok1 := instrs[1].(*ssa.Call)
	unlockField, ok2 := instrs[2].(*ssa.FieldAddr)
	unlock, ok3 := instrs[3].(*ssa.Defer)
	run, ok4 := instrs[4].(*ssa.Call)
	_, ok5 := instrs[5].(*ssa.RunDefers)
	_, ok6 := instrs[6].(*ssa.Return)
	if !ok0 || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 ||
		lockField.X != fn.Params[0] || unlockField.X != fn.Params[0] ||
		lockField.Field != unlockField.Field ||
		run.Call.Value != fn.Params[1] || len(run.Call.Args) != 0 {
		return nil
	}
	name := mutexMethod(&lock.Call, lockField)
	if (name != "Lock" && name != "RLock") ||
		mutexMethod(&unlock.Call, unlockField) != strings.Replace(name, "Lock", "Unlock", 1) {
		return nil
	}
	fact := &callbackLock{Field: lockField.Field, Exclusive: name == "Lock"}
	pc.pass.ExportObjectFact(obj.Origin(), fact)
	return fact
}

// mutexMethod returns the name of the mutex method that the call invokes on
// addr, or an empty string.
func mutexMethod(call *ssa.CallCommon, addr ssa.Value) string {
	callee := call.StaticCallee()
	if callee == nil || len(call.Args) != 1 || call.Args[0] != addr {
		return ""
	}
	obj, ok := callee.Object().(*types.Func)
	if !ok || obj.Signature().Recv() == nil || !mutexRE.MatchString(obj.FullName()) {
		return ""
	}
	return obj.Name()
}

// callbackSlot follows the generic declaration: importers need its contract,
// not an SSA body for a particular instantiation. Only ordinary package-level
// functions own these facts; a generated wrapper may share a method's object.
func (pc *passContext) callbackSlot(fn *ssa.Function) int {
	if fn == nil || fn.Parent() != nil {
		return -1
	}
	if origin := fn.Origin(); origin != nil {
		fn = origin
	}
	obj, ok := fn.Object().(*types.Func)
	if !ok || fn.Pkg == nil || fn.Pkg.Members[obj.Name()] != fn {
		return -1
	}
	obj = obj.Origin()
	if obj.Pkg() != pc.pass.Pkg {
		var slot callbackSlot
		if pc.pass.ImportObjectFact(obj, &slot) {
			return int(slot)
		}
		return -1
	}
	if slot, ok := pc.callbackSlots[fn]; ok {
		return slot
	}
	for i, param := range fn.Params {
		if _, ok := param.Type().Underlying().(*types.Signature); !ok {
			continue
		}
		// Reject recursive forwarding rather than assuming a cycle is safe.
		pc.callbackSlots[fn] = -1
		if pc.onlyCalls(fn, param) {
			pc.callbackSlots[fn] = i
			slot := callbackSlot(i)
			pc.pass.ExportObjectFact(obj, &slot)
			return i
		}
	}
	return -1
}

// onlyCalls accepts direct calls to param and calls that pass it to a
// previously proved slot. Even a completely synchronous call to another
// function value could change which locks are held before param runs.
func (pc *passContext) onlyCalls(fn *ssa.Function, param *ssa.Parameter) bool {
	called := false
	for _, block := range fn.Blocks {
		for _, inst := range block.Instrs {
			switch x := inst.(type) {
			case *ssa.Call:
				c := x.Common()
				n := slices.Index(c.Args, ssa.Value(param))
				if n >= 0 {
					if n != pc.callbackSlot(c.StaticCallee()) || slices.Contains(c.Args[n+1:], ssa.Value(param)) {
						return false
					}
				} else if c.Value != param {
					if b, ok := c.Value.(*ssa.Builtin); ok && b.Name() == "len" {
						continue
					}
					return false
				}
				called = true
				continue
			case *ssa.UnOp:
				if x.Op != token.MUL {
					return false
				}
			case *ssa.BinOp, *ssa.ChangeType, *ssa.Convert, *ssa.If,
				*ssa.IndexAddr, *ssa.Jump, *ssa.MakeInterface, *ssa.Panic,
				*ssa.Phi, *ssa.Return:
			default:
				// Includes stores, goroutines, defers and unknown instructions.
				return false
			}
			for _, operand := range inst.Operands(nil) {
				if *operand == param {
					return false
				}
			}
		}
	}
	return called
}

// callback returns the closure or bound method that a proved helper only calls
// before it returns. Passing the same value twice may let it escape.
func (pc *passContext) callback(call *ssa.CallCommon) ssa.Value {
	args := call.Args
	callee := call.StaticCallee()
	for i, arg := range args {
		if anonymousFunction(arg) == nil ||
			slices.Contains(args[:i], arg) || slices.Contains(args[i+1:], arg) {
			continue
		}
		if pc.receiverCallbackLock(callee) != nil || pc.callbackSlot(callee) == i {
			return arg
		}
	}
	return nil
}

// passesCallback reports whether inst passes fn to a proved helper.
func (pc *passContext) passesCallback(inst ssa.Instruction, fn ssa.Value) bool {
	call, ok := inst.(*ssa.Call)
	return ok && pc.callback(&call.Call) == fn
}

// anonymousFunction returns the function of a closure or a bound method, or nil.
// A named function is checked on its own.
func anonymousFunction(v ssa.Value) *ssa.Function {
	switch x := v.(type) {
	case *ssa.MakeClosure:
		return x.Fn.(*ssa.Function)
	case *ssa.Function:
		if x.Object() == nil {
			return x
		}
	}
	return nil
}

// lockIdentity names a mutex independently of the contents of memory: by an SSA
// value, which cannot change, and the fields between it and the mutex. Equal
// identities name the same mutex unless the SSA value is evaluated again. The
// zero value names no mutex.
type lockIdentity struct {
	base ssa.Value
	path string
}

func identifyLock(rv resolvedValue) lockIdentity {
	if rv.value == nil {
		return lockIdentity{}
	}
	if ptr, ok := rv.value.Type().Underlying().(*types.Pointer); ok {
		if _, ok := ptr.Elem().Underlying().(*types.Pointer); ok {
			// An annotation can name a mutex through a pointer variable.
			return lockIdentity{}
		}
	}
	path := ""
	for _, entry := range rv.fieldList {
		field, ok := entry.(*fieldStruct)
		if !ok {
			return lockIdentity{} // The code can replace a pointer.
		}
		path += fmt.Sprintf(".%d", field.Field)
	}
	for v := rv.value; ; {
		switch x := v.(type) {
		case *ssa.FieldAddr:
			path = fmt.Sprintf(".%d%s", x.Field, path)
			v = x.X
			continue
		case *ssa.Extract:
			// Annotations can name a result before it is extracted.
			path = fmt.Sprintf("#%d%s", x.Index, path)
			v = x.Tuple
			continue
		case *ssa.FreeVar:
			if v = capturedVariable(x); v == nil {
				return lockIdentity{}
			}
			continue
		case *ssa.UnOp:
			if x.Op == token.MUL {
				if value := constantValue(x.X); value != nil {
					v = value
					continue
				}
			}
		}
		return lockIdentity{base: v, path: path}
	}
}

// capturedVariable returns the variable that a closure captures, or nil for the
// receiver of a bound method.
func capturedVariable(v *ssa.FreeVar) ssa.Value {
	fn := v.Parent()
	refs := fn.Referrers()
	if refs == nil {
		return nil
	}
	for _, ref := range *refs {
		if closure, ok := ref.(*ssa.MakeClosure); ok {
			return closure.Bindings[slices.Index(fn.FreeVars, v)]
		}
	}
	return nil
}

// constantValue returns the value of the variable at addr, or nil unless the
// block that creates the variable assigns it before any other use, and all other
// uses only read it. The value is older than all reads of the variable, so
// identifyLock cannot follow a cycle.
func constantValue(addr ssa.Value) ssa.Value {
	for {
		captured, ok := addr.(*ssa.FreeVar)
		if !ok {
			break
		}
		addr = capturedVariable(captured)
	}
	variable, ok := addr.(*ssa.Alloc)
	if !ok {
		return nil
	}
	refs := *variable.Referrers()
	instrs := variable.Block().Instrs
	first := slices.IndexFunc(instrs, func(inst ssa.Instruction) bool {
		return slices.Contains(refs, inst)
	})
	if first < 0 {
		return nil
	}
	store, ok := instrs[first].(*ssa.Store)
	if !ok || store.Addr != variable {
		return nil
	}
	for _, ref := range refs {
		if ref != store && !onlyReads(ref, variable) {
			return nil
		}
	}
	return store.Val
}

// onlyReads reports whether inst, which uses the address of a variable, only
// reads the variable or captures it in a closure that only reads it.
func onlyReads(inst ssa.Instruction, addr ssa.Value) bool {
	switch x := inst.(type) {
	case *ssa.UnOp:
		return x.Op == token.MUL
	case *ssa.MakeClosure:
		for i, binding := range x.Bindings {
			if binding != addr {
				continue
			}
			captured := x.Fn.(*ssa.Function).FreeVars[i]
			for _, ref := range *captured.Referrers() {
				if !onlyReads(ref, captured) {
					return false
				}
			}
		}
		return true
	}
	return false
}

// loan has the locks that are held, and whether exclusively, during one call of
// a helper.
type loan struct {
	locks map[lockIdentity]bool
	// uncertain is set if the analysis that made the loan cannot be sure that
	// its locks are held. It can also discover that after the call.
	uncertain *bool
}

// closureUse records how the code uses a closure or a bound method.
type closureUse struct {
	ignore bool
	// escapes is set for each use other than a direct call or a callback.
	escapes bool
	// passed is set if a proved helper receives the closure, also in a deferred
	// or go call.
	passed bool
	// loans has an entry for each analysis of a call that passes the callback.
	loans []loan
}

// useClosure returns the uses of fn, which needs a check of its own.
func (pc *passContext) useClosure(fn *ssa.Function, lff *lockFunctionFacts) *closureUse {
	use, ok := pc.closureUses[fn]
	if !ok {
		use = &closureUse{ignore: lff.Ignore}
		pc.closureUses[fn] = use
	}
	return use
}

// lend records the locks that callback can borrow from this call of its helper.
func (pc *passContext) lend(
	call *ssa.Call,
	callback ssa.Value,
	lff *lockFunctionFacts,
	ls *lockState,
) {
	locks := make(map[lockIdentity]bool)
	add := func(lock lockIdentity, exclusive bool) {
		if lock != (lockIdentity{}) {
			locks[lock] = locks[lock] || exclusive
		}
	}
	for lock, exclusive := range pc.borrowed {
		add(lock, exclusive)
	}
	for _, info := range ls.lockedMutexes {
		add(info.identity, info.exclusive)
	}
	if fact := pc.receiverCallbackLock(call.Call.StaticCallee()); fact != nil {
		field := fieldList{&fieldStruct{Field: fact.Field}}
		add(identifyLock(makeResolvedValue(call.Call.Args[0], field)), fact.Exclusive)
	}
	use := pc.useClosure(anonymousFunction(callback), lff)
	use.loans = append(use.loans, loan{locks: locks, uncertain: ls.uncertain})
}

// borrowedLocks returns the locks that are held in every call of the closure.
func (use *closureUse) borrowedLocks() map[lockIdentity]bool {
	if use.escapes || len(use.loans) == 0 {
		return nil
	}
	borrowed := use.loans[0].locks
	for _, loan := range use.loans {
		if *loan.uncertain {
			return nil
		}
		for lock, exclusive := range borrowed {
			if other, ok := loan.locks[lock]; !ok {
				delete(borrowed, lock)
			} else {
				borrowed[lock] = exclusive && other
			}
		}
	}
	return borrowed
}

// borrows reports whether the callers of the checked callback hold a lock, and
// whether they hold it exclusively. A borrowed lock only satisfies guards and
// preconditions. It is not part of a lockState.
func (pc *passContext) borrows(rv resolvedValue, exclusiveRequired bool) (exclusive, ok bool) {
	if recv, ok := rv.value.(*ssa.FreeVar); ok {
		if bound, ok := pc.boundMethods[recv.Parent()]; ok {
			rv.value = bound.Bindings[0]
		}
	}
	exclusive, ok = pc.borrowed[identifyLock(rv)]
	return exclusive, ok && (exclusive || !exclusiveRequired)
}

// forceLock marks a lock as held because of an annotation. If the callback also
// borrows it, a later release of the borrowed lock would look correct.
func (pc *passContext) forceLock(rv resolvedValue, exclusive bool, ls *lockState) string {
	if _, ok := pc.borrows(rv, false /* exclusiveRequired */); ok {
		*ls.uncertain = true
	}
	s, _ := ls.lockField(rv, exclusive)
	return s
}

// evaluate notes that v gets a value, which can differ from its previous one. A
// lock that was identified by the previous value has no identity anymore.
func (pc *passContext) evaluate(v ssa.Value, ls *lockState) {
	for _, info := range ls.lockedMutexes {
		if info.identity.base == v {
			*ls.uncertain = true
		}
	}
	maps.DeleteFunc(pc.borrowed, func(lock lockIdentity, _ bool) bool { return lock.base == v })
}

// checkClosureUse checks a function literal or a bound method that has uses other
// than direct calls. The function that contains it must have been checked.
func (pc *passContext) checkClosureUse(fn *ssa.Function) {
	use, ok := pc.closureUses[fn]
	if !ok {
		// Code that is not reachable can contain a function literal.
		pc.checkFunction(nil, fn, &lockFunctionFacts{}, nil, false /* force */)
		return
	}
	if bound, ok := pc.boundMethods[fn]; ok && use.passed {
		pc.boundPos = bound.Pos()
	}
	defer func() { pc.boundPos = token.NoPos }()
	lff := &lockFunctionFacts{Ignore: use.ignore}
	if borrowed := use.borrowedLocks(); len(borrowed) != 0 {
		// The callback can release a lock that it borrows, and an
		// annotation can suppress the report. Then the analysis is
		// uncertain: discard it, and check the callback without borrowed
		// locks.
		var reports []func()
		pc.borrowed, pc.reports = borrowed, &reports
		pc.checkFunction(nil, fn, lff, nil, true /* force */)
		pc.borrowed, pc.reports = nil, nil
		if !*pc.uncertain {
			for _, report := range reports {
				report()
			}
			return
		}
		pc.recheck = true
		defer func() { pc.recheck = false }()
	}
	pc.checkFunction(nil, fn, lff, nil, true /* force */)
}

// boundCall gives a position to the call in the body of a bound method, which
// SSA generates.
type boundCall struct {
	*ssa.Call
	pos token.Pos
}

func (c *boundCall) Pos() token.Pos { return c.pos }
