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

// callbackLock describes a straight-line receiver-lock wrapper. The helper
// acquires this field, defers its matching release, and invokes its callback.
// It performs no other operations that could change the callback's lock state.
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
	// Imported declarations also have a Synthetic description. Compare their
	// receiver types instead: promoted wrappers may share the method's Object
	// while accepting a different receiver layout.
	if !ok || obj.Signature().Recv() == nil ||
		!types.Identical(fn.Signature.Recv().Type(), obj.Signature().Recv().Type()) {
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
	// SSA adds a return-only recovery block for functions with defers.
	// No additional ordinary control-flow path is part of this contract.
	for _, block := range fn.Blocks[1:] {
		if block != fn.Recover || len(block.Instrs) != 1 {
			return nil
		}
		ret, ok := block.Instrs[0].(*ssa.Return)
		if !ok || len(ret.Results) != 0 {
			return nil
		}
	}
	sig, ok := fn.Params[1].Type().Underlying().(*types.Signature)
	if !ok || sig.Params().Len() != 0 || sig.Results().Len() != 0 {
		return nil
	}
	var field *ssa.FieldAddr
	var acquire *types.Func
	stage := 0
	fact := &callbackLock{}
	for _, inst := range fn.Blocks[0].Instrs {
		switch x := inst.(type) {
		case *ssa.FieldAddr:
			if x.X != fn.Params[0] || (field != nil && x.Field != field.Field) {
				return nil
			}
			field = x
			fact.Field = x.Field
		case *ssa.Call:
			if stage == 0 && field != nil && len(x.Call.Args) == 1 && x.Call.Args[0] == field {
				callee := x.Call.StaticCallee()
				if callee == nil || callee.Object() == nil || !mutexRE.MatchString(callee.Object().(*types.Func).FullName()) {
					return nil
				}
				acquire = callee.Object().(*types.Func)
				if acquire.Signature().Recv() == nil {
					return nil
				}
				switch callee.Name() {
				case "Lock":
					fact.Exclusive = true
				case "RLock":
				default:
					return nil
				}
				stage++
			} else if stage == 2 && x.Call.Value == fn.Params[1] && len(x.Call.Args) == 0 {
				stage++
			} else {
				return nil
			}
		case *ssa.Defer:
			callee := x.Call.StaticCallee()
			name := "RUnlock"
			if fact.Exclusive {
				name = "Unlock"
			}
			if stage != 1 || callee == nil || callee.Name() != name || len(x.Call.Args) != 1 || x.Call.Args[0] != field {
				return nil
			}
			release, ok := callee.Object().(*types.Func)
			if !ok || release.Signature().Recv() == nil || release.Pkg() != acquire.Pkg() ||
				!types.Identical(release.Signature().Recv().Type(), acquire.Signature().Recv().Type()) {
				return nil
			}
			stage++
		case *ssa.RunDefers:
			if stage != 3 {
				return nil
			}
			stage++
		case *ssa.Return:
			if stage != 4 || len(x.Results) != 0 {
				return nil
			}
			stage++
		default:
			return nil
		}
	}
	if stage != 5 {
		return nil
	}
	pc.pass.ExportObjectFact(obj.Origin(), fact)
	return fact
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
			case *ssa.BinOp, *ssa.ChangeType, *ssa.Convert, *ssa.Extract,
				*ssa.Field, *ssa.FieldAddr, *ssa.If, *ssa.Index, *ssa.IndexAddr,
				*ssa.Jump, *ssa.MakeInterface, *ssa.Panic, *ssa.Phi, *ssa.Return:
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

// callback returns the function value invoked by a proved helper. Passing the
// same value through another slot may let it escape.
func (pc *passContext) callback(call *ssa.Call) ssa.Value {
	if pc.probeFailed != nil {
		return nil // No function borrows locks in checkAlone.
	}
	args := call.Common().Args
	for i, arg := range args {
		switch x := arg.(type) {
		case *ssa.MakeClosure, *ssa.Function:
			if fn, ok := x.(*ssa.Function); ok && fn.Object() != nil {
				continue // A named function is checked on its own.
			}
			if fact := pc.receiverCallbackLock(call.Call.StaticCallee()); fact != nil {
				return arg
			}
			if pc.callbackSlot(call.Common().StaticCallee()) == i &&
				!slices.Contains(args[:i], arg) && !slices.Contains(args[i+1:], arg) {
				return arg
			}
		}
	}
	return nil
}

// capturedVariable returns the variable that v captures, directly or through
// the closures between them.
func capturedVariable(v *ssa.FreeVar) ssa.Value {
	fn := v.Parent()
	for _, ref := range *fn.Referrers() {
		if closure, ok := ref.(*ssa.MakeClosure); ok {
			binding := closure.Bindings[slices.Index(fn.FreeVars, v)]
			if outer, ok := binding.(*ssa.FreeVar); ok {
				return capturedVariable(outer)
			}
			return binding
		}
	}
	return v
}

// forgetClosureWrites gives a new identity to each known value that a closure in
// the outermost enclosing function can replace. The analysis does not order the
// writes of callbacks: any of them can precede the next instruction.
func (l *lockState) forgetClosureWrites() {
	fn := l.valueIDs.root
	for fn.Parent() != nil {
		fn = fn.Parent()
	}
	// Values copied from a replaced value can be out of date too.
	forgotten := make(map[string]struct{})
	l.collectClosureWrites(fn, forgotten)
	l.modify()
	for _, key := range slices.Sorted(maps.Keys(l.stored)) {
		value := l.stored[key]
		for old := range forgotten {
			if strings.Contains(value.key, old) {
				l.stored[key] = valueIdentity{
					key:    fmt.Sprintf("{memory:%d}", l.memoryIDs.Add(1)),
					object: value.object,
				}
				break
			}
		}
	}
	maps.DeleteFunc(l.loaded, func(_ *ssa.UnOp, value valueIdentity) bool {
		for old := range forgotten {
			if strings.Contains(value.key, old) {
				return true
			}
		}
		return false
	})
}

// collectClosureWrites adds the known values that a closure in fn can replace.
func (l *lockState) collectClosureWrites(fn *ssa.Function, values map[string]struct{}) {
	for _, closure := range fn.AnonFuncs {
		for _, block := range closure.Blocks {
			for _, inst := range block.Instrs {
				if store, ok := inst.(*ssa.Store); ok {
					l.collectWrite(store.Addr, values)
				}
			}
		}
		l.collectClosureWrites(closure, values)
	}
}

// collectWrite adds the known values that a write to addr, or to an alias of it,
// can replace.
func (l *lockState) collectWrite(addr ssa.Value, values map[string]struct{}) {
	// Part of the addresses that the write can change. An empty string is a
	// part of every address.
	var part string
	switch x := addr.(type) {
	case *ssa.Alloc:
		// Closures that capture this variable write to a FreeVar.
		return
	case *ssa.FreeVar:
		variable := capturedVariable(x)
		for _, free := range l.valueIDs.root.FreeVars {
			if capturedVariable(free) == variable {
				variable = free
				break
			}
		}
		part, _ = l.valueAndObject(variable)
	case *ssa.Global:
		part, _ = l.valueAndObject(x)
	case *ssa.FieldAddr:
		field, _ := findField(x.X.Type(), x.Field)
		part = "." + field.Name() + ")"
	case *ssa.IndexAddr:
		part = "["
	}
	for key, value := range l.stored {
		if strings.Contains(key, part) {
			values[value.key] = struct{}{}
		}
	}
}

// checkAlone reports whether a closure passes the checks without the locks of
// its caller. It reports no failures.
func (pc *passContext) checkAlone(fn *ssa.Function, lff *lockFunctionFacts) bool {
	if valid, ok := pc.validAlone[fn]; ok {
		return valid
	}
	outer := pc.probeFailed
	failed := false
	pc.probeFailed = &failed
	pc.checkFunction(nil, fn, &lockFunctionFacts{Ignore: lff.Ignore}, nil, true /* force */)
	pc.probeFailed = outer
	pc.validAlone[fn] = !failed
	return !failed
}

// checkCallback checks an invocation of a callback. The caller's locks can make
// a closure valid that is not valid alone, but not the reverse: the analysis can
// miss that the closure locks a different object.
func (pc *passContext) checkCallback(
	pos token.Pos,
	callback ssa.Value,
	lff *lockFunctionFacts,
	ls *lockState,
) {
	// The helper supplies the callback's arguments and consumes its result.
	// Only guards of a captured receiver or a global can be checked here.
	site := &callSite{args: &ssa.CallCommon{Value: callback}, pos: pos, callback: true}
	after := ls.fork()
	if ls.inCallback {
		// The rest of the outer callback also uses the caller's locks.
		defer ls.forgetClosureWrites()
	}
	switch x := callback.(type) {
	case *ssa.MakeClosure:
		if pc.checkAlone(x.Fn.(*ssa.Function), lff) {
			return
		}
		// SSA puts the range keyword's position on the yield function it
		// creates for a range loop. The call to the iterator has no position
		// of its own.
		if !pos.IsValid() {
			site.pos = x.Fn.Pos()
		}
	case *ssa.Function:
		if pc.checkAlone(x, lff) {
			return
		}
	}
	after.inCallback = true
	after.forgetClosureWrites()
	pc.checkCall(site, lff, after)
	// The helper can repeat the invocation.
	if _, forced := pc.forced[pc.positionKey(site.pos)]; !ls.hasSameLocks(after) && !forced && !lff.Ignore {
		pc.maybeFail(site.pos, "callback must preserve held locks (before: %s, after: %s)", ls, after)
	}
}
