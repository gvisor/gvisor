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
	"go/token"
	"go/types"
	"slices"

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
	args := call.Common().Args
	for i, arg := range args {
		switch arg.(type) {
		case *ssa.MakeClosure, *ssa.Function:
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

// A failureKey identifies a source diagnostic across simulated invocations.
// The resolved receiver and the set of held locks can change on each visit.
type failureKey struct {
	pos    token.Pos
	format string
	guard  string // Declared guard, when an instruction checks several.
}

// reportOnce returns a filter that accepts each failure once, if previous
// accepts it. A nil previous accepts all failures.
func reportOnce(previous func(failureKey) bool) func(failureKey) bool {
	reported := make(map[failureKey]struct{})
	return func(f failureKey) bool {
		if _, ok := reported[f]; ok {
			return false
		}
		reported[f] = struct{}{}
		return previous == nil || previous(f)
	}
}

// checkCallback joins zero invocations with each possible subsequent one.
// For example, a callback can reassign a captured pointer without changing
// any held locks. Neither the next invocation nor the caller can rely on the
// old pointer value. As with loop backedges, each intersection only drops facts.
func (pc *passContext) checkCallback(pos token.Pos, callback ssa.Value, lff *lockFunctionFacts, ls *lockState) {
	// SSA puts the range keyword's position on the yield function it creates
	// for a range loop. The call to the iterator has no position of its own.
	if closure, ok := callback.(*ssa.MakeClosure); ok && !pos.IsValid() {
		pos = closure.Fn.Pos()
	}
	// The helper supplies the callback's arguments and consumes its result.
	// Only a captured receiver or a named predicate's global guards can be
	// resolved at this call site.
	site := &callSite{args: &ssa.CallCommon{Value: callback}, pos: pos}
	defer func(previous func(failureKey) bool) { pc.shouldReport = previous }(pc.shouldReport)
	if lff.Ignore {
		pc.shouldReport = func(failureKey) bool { return false }
	} else {
		pc.shouldReport = reportOnce(pc.shouldReport)
	}
	for visit := 0; ; visit++ {
		if visit == 1 {
			// A repeat is not a new field use for inferred guard suggestions.
			defer func(first map[types.Object]*objectObservations) { pc.observations = first }(pc.observations)
			pc.observations = nil
		}
		result := ls.fork()
		pc.checkCall(site, lff, result)
		if !ls.hasSameLocks(result) {
			pc.maybeFail(pos, "callback must preserve held locks (before: %s, after: %s)", ls, result)
			return
		}
		// The lock sets agree even when their alias representatives differ.
		// Keep the caller's lock representation across the zero-call path.
		next := ls.fork()
		next.intersectValues(result)
		if ls.equivalent(next) {
			return
		}
		*ls = *next
	}
}
