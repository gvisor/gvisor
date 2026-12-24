// Copyright 2020 The gVisor Authors.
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
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/tools/go/ssa"
)

// lockInfo describes a held lock.
type lockInfo struct {
	exclusive bool
	object    types.Object
}

// valueIdentity preserves the identity resolved when a value was evaluated.
type valueIdentity struct {
	key    string
	object types.Object

	// Boolean facts are retained only for values loaded from private locals.
	boolean      bool
	knownBoolean bool
}

// lockState tracks the locking state and aliases.
type lockState struct {
	// lockedMutexes is used to track which mutexes in a given struct are
	// currently locked. Note that most of the heavy lifting is done by
	// valueAndObject below, which maps to specific structure fields, etc.
	//
	// The value indicates whether this is an exclusive lock.
	lockedMutexes map[string]lockInfo

	aliases map[string]string

	// bindings substitutes parameters and captured addresses at inline calls.
	bindings map[ssa.Value]ssa.Value

	// stored maps resolved memory addresses to their known contents. Reads
	// cache the initial contents, so a join can distinguish unchanged memory
	// from a value that is no longer known.
	stored map[string]valueIdentity

	// unknownMemory means that an absent stored entry no longer identifies
	// untouched initial memory. Reads instead assign a fresh identity and
	// cache it until the contents change or a join loses that fact.
	unknownMemory bool

	// memoryIDs allocates identities shared across forks and inline calls.
	// Its progress is not part of the facts compared at control-flow joins.
	memoryIDs *atomic.Uint64

	// valueIDs allocates deterministic identifiers for SSA values across forks.
	valueIDs *valueIDAllocator

	// loaded records evaluated values independently of subsequent stores.
	// The keys are *ssa.UnOp and *ssa.Lookup instructions.
	loaded map[ssa.Value]valueIdentity

	// defers are the stack of defers that have been pushed.
	defers []*ssa.Defer

	// refs indicates the number of references on this structure. If it's
	// greater than one, we will do copy-on-write.
	refs *int32
}

// valueIDAllocator allocates deterministic unique numbers for SSA values.
type valueIDAllocator struct {
	// root's parameters already have unique names in the initial lock state.
	root *ssa.Function
	// sizes has the integer sizes of the target architecture.
	sizes types.Sizes
	mu    sync.Mutex
	ids   map[ssa.Value]uint64
	next  uint64
}

func (a *valueIDAllocator) idFor(v ssa.Value) uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	if id, ok := a.ids[v]; ok {
		return id
	}
	a.next++
	a.ids[v] = a.next
	return a.next
}

// newLockState makes a new lockState.
func newLockState() *lockState {
	refs := int32(1) // Not shared.
	return &lockState{
		lockedMutexes: make(map[string]lockInfo),
		aliases:       make(map[string]string),
		bindings:      make(map[ssa.Value]ssa.Value),
		stored:        make(map[string]valueIdentity),
		memoryIDs:     new(atomic.Uint64),
		valueIDs:      &valueIDAllocator{ids: make(map[ssa.Value]uint64)},
		loaded:        make(map[ssa.Value]valueIdentity),
		defers:        make([]*ssa.Defer, 0),
		refs:          &refs,
	}
}

// fork forks the locking state. When a lockState is forked, any modifications
// will cause maps to be copied.
func (l *lockState) fork() *lockState {
	if l == nil {
		return newLockState()
	}
	atomic.AddInt32(l.refs, 1)
	return &lockState{
		lockedMutexes: l.lockedMutexes,
		aliases:       l.aliases,
		bindings:      l.bindings,
		stored:        l.stored,
		unknownMemory: l.unknownMemory,
		memoryIDs:     l.memoryIDs,
		valueIDs:      l.valueIDs,
		loaded:        l.loaded,
		defers:        l.defers,
		refs:          l.refs,
	}
}

// modify indicates that this state will be modified.
func (l *lockState) modify() {
	if atomic.LoadInt32(l.refs) > 1 {
		// Copy the lockedMutexes.
		l.lockedMutexes = maps.Clone(l.lockedMutexes)

		// Copy the aliases.
		l.aliases = maps.Clone(l.aliases)

		// Copy the stored values.
		l.bindings = maps.Clone(l.bindings)
		l.stored = maps.Clone(l.stored)
		l.loaded = maps.Clone(l.loaded)

		// Copy the defers.
		l.defers = slices.Clone(l.defers)

		// Drop our reference.
		atomic.AddInt32(l.refs, -1)
		newRefs := int32(1) // Not shared.
		l.refs = &newRefs
	}
}

// isHeld indicates whether the field is held is not.
//
// Precondition: rv must be valid.
func (l *lockState) isHeld(rv resolvedValue, exclusiveRequired bool) (string, bool) {
	if !rv.valid() {
		panic("invalid resolvedValue passed to isHeld")
	}
	s, _ := rv.valueAndObject(l)
	s = l.aliasKey(s)
	info, ok := l.lockedMutexes[s]
	if !ok {
		return s, false
	}
	// Accept a weaker lock if exclusiveRequired is false.
	if exclusiveRequired && !info.exclusive {
		return s, false
	}
	return s, true
}

// lockField locks the given field.
//
// If false is returned, the field was already locked.
//
// Precondition: rv must be valid.
func (l *lockState) lockField(rv resolvedValue, exclusive bool) (string, bool) {
	if !rv.valid() {
		panic("invalid resolvedValue passed to isHeld")
	}
	s, obj := rv.valueAndObject(l)
	s = l.aliasKey(s)
	if _, ok := l.lockedMutexes[s]; ok {
		return s, false
	}
	l.modify()
	l.lockedMutexes[s] = lockInfo{
		exclusive: exclusive,
		object:    obj,
	}
	return s, true
}

// unlockField unlocks the given field.
//
// If false is returned, the field was not locked.
//
// Precondition: rv must be valid.
func (l *lockState) unlockField(rv resolvedValue, exclusive bool) (string, bool) {
	if !rv.valid() {
		panic("invalid resolvedValue passed to isHeld")
	}
	s, _ := rv.valueAndObject(l)
	s = l.aliasKey(s)
	info, ok := l.lockedMutexes[s]
	if !ok {
		return s, false
	}
	if info.exclusive != exclusive {
		return s, false
	}
	l.modify()
	delete(l.lockedMutexes, s)
	return s, true
}

// downgradeField downgrades the given field.
//
// If false was returned, the field was not downgraded.
//
// Precondition: rv must be valid.
func (l *lockState) downgradeField(rv resolvedValue) (string, bool) {
	if !rv.valid() {
		panic("invalid resolvedValue passed to isHeld")
	}
	s, _ := rv.valueAndObject(l)
	s = l.aliasKey(s)
	info, ok := l.lockedMutexes[s]
	if !ok {
		return s, false
	}
	if !info.exclusive {
		return s, false
	}
	l.modify()
	info.exclusive = false
	l.lockedMutexes[s] = info // Downgraded.
	return s, true
}

// bound follows bindings from an inline function to its caller.
func (l *lockState) bound(v ssa.Value) ssa.Value {
	for {
		other, ok := l.bindings[v]
		if !ok {
			return v
		}
		v = other
	}
}

func (l *lockState) bind(v, other ssa.Value) {
	l.modify()
	if v == other {
		delete(l.bindings, v)
		return
	}
	other = l.bound(other)
	if v != other {
		l.bindings[v] = other
	}
}

// store records a write, including writes through captured caller variables.
func (l *lockState) store(addr ssa.Value, v ssa.Value) {
	addrKey, _ := l.valueAndObject(addr)
	key, obj := l.valueAndObject(v)
	boolean, known := l.booleanValue(v)
	if known {
		// A named call can mutate an escaped address without being analyzed
		// inline. Do not use such memory to exclude a control-flow path.
		_, local := l.bound(addr).(*ssa.Alloc)
		known = local && localAddress(l.bound(addr), make(map[ssa.Value]struct{}))
	}
	l.modify()
	if _, ok := v.Type().Underlying().(*types.Struct); ok {
		l.forgetContents(addrKey)
		l.storeValue(addrKey, valueIdentity{key: key, object: obj}, v.Type())
		return
	}
	if canBeArray(v.Type()) {
		l.forgetContents(addrKey)
	}
	l.stored[addrKey] = valueIdentity{key: key, object: obj, boolean: boolean && known, knownBoolean: known}
}

// elementKey identifies an element of an array, slice or map.
func (l *lockState) elementKey(base, index ssa.Value) string {
	baseKey, _ := l.valueAndObject(base)
	key, _ := l.valueAndObject(index)
	return fmt.Sprintf("%s[%s]", baseKey, key)
}

// entryKey identifies the storage of a map entry. SSA has no address for it.
func (l *lockState) entryKey(m, index ssa.Value) string {
	return fmt.Sprintf("&(%s)", l.elementKey(m, index))
}

// holdsReference reports whether a map entry of typ can lead to a lock. A mutex
// in the entry itself cannot be locked, because the entry has no address.
func holdsReference(typ types.Type) bool {
	switch x := typ.Underlying().(type) {
	case *types.Basic:
		return x.Kind() == types.UnsafePointer
	case *types.Array:
		return holdsReference(x.Elem())
	case *types.Struct:
		for field := range x.Fields() {
			if holdsReference(field.Type()) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

// updateMap records a write to a map entry. Two different index values can be
// equal at run time, so the write can replace any known entry of the map.
func (l *lockState) updateMap(inst *ssa.MapUpdate) {
	if !holdsReference(inst.Value.Type()) {
		return
	}
	mapKey, _ := l.valueAndObject(inst.Map)
	l.forgetContents(mapKey)
	key, obj := l.valueAndObject(inst.Value)
	l.storeValue(l.entryKey(inst.Map, inst.Key), valueIdentity{key: key, object: obj}, inst.Value.Type())
}

// lookup snapshots a map entry when the instruction executes, like load.
func (l *lockState) lookup(inst *ssa.Lookup) {
	// The type of the map can be a type parameter, so use the result's type.
	elem := inst.Type()
	if inst.CommaOk {
		elem = elem.(*types.Tuple).At(0).Type()
	}
	// updateMap does not track writes to the other maps.
	value := valueIdentity{key: l.elementKey(inst.X, inst.Index)}
	if holdsReference(elem) {
		value = l.snapshot(l.entryKey(inst.X, inst.Index), nil, elem)
	}
	l.modify()
	l.loaded[inst] = value
}

// fieldKey identifies field storage, independently of the value it contains.
func fieldKey(base string, field types.Object) string {
	return fmt.Sprintf("&(%s.%s)", base, field.Name())
}

// forgetContents gives known subobjects new identities after a whole-value store.
// Pointer referents have their own identities and are not part of the copy. The
// initial identity of a subobject without an entry is not in use, so it can name
// the new contents.
func (l *lockState) forgetContents(base string) {
	l.modify()
	id := l.memoryIDs.Add(1)
	for stored, value := range l.stored {
		for key := stored; strings.HasPrefix(key, "&("); {
			key = strings.TrimPrefix(key, "&(")
			if strings.HasPrefix(key, base+".") || strings.HasPrefix(key, base+"[") {
				l.stored[stored] = valueIdentity{key: fmt.Sprintf("{memory:%d:%s}", id, stored), object: value.object}
				break
			}
		}
	}
}

// storeValue copies field contents, not their addresses: a copied pointer still
// refers to the original object, but an embedded mutex has distinct storage.
func (l *lockState) storeValue(dst string, value valueIdentity, typ types.Type) {
	if st, ok := typ.Underlying().(*types.Struct); ok {
		for field := range st.Fields() {
			key, obj := l.loadKeyAndObject(fieldKey(value.key, field), field)
			l.storeValue(fieldKey(dst, field), valueIdentity{key: key, object: obj}, field.Type())
		}
	}
	l.modify()
	l.stored[dst] = value
}

// snapshot freezes value fields before later writes can change their source.
// In particular, SSA represents a struct copy as a load followed by a store.
func (l *lockState) snapshot(src string, obj types.Object, typ types.Type) valueIdentity {
	if st, ok := typ.Underlying().(*types.Struct); ok {
		value := valueIdentity{key: fmt.Sprintf("{memory:%d}", l.memoryIDs.Add(1)), object: obj}
		for field := range st.Fields() {
			contents := l.snapshot(fieldKey(src, field), field, field.Type())
			l.modify()
			l.stored[fieldKey(value.key, field)] = contents
		}
		return value
	}
	if canBeArray(typ) {
		// Array elements are not tracked through copies. Keep the evaluated
		// value distinct from mutable source storage nonetheless.
		return valueIdentity{key: fmt.Sprintf("{memory:%d}", l.memoryIDs.Add(1)), object: obj}
	}
	l.loadKeyAndObject(src, obj)
	return l.stored[src]
}

// localAddress reports whether every use of an address is visible to inline
// analysis. Capturing it is safe only when every use of the closure is a direct
// call or defer, and the corresponding free variable has only local uses too.
func localAddress(addr ssa.Value, seen map[ssa.Value]struct{}) bool {
	if _, ok := seen[addr]; ok {
		return true
	}
	seen[addr] = struct{}{}
	refs := addr.Referrers()
	if refs == nil {
		return false
	}
	for _, ref := range *refs {
		switch x := ref.(type) {
		case *ssa.UnOp:
			if x.Op != token.MUL || x.X != addr {
				return false
			}
		case *ssa.Store:
			if x.Addr != addr {
				return false
			}
		case *ssa.MakeClosure:
			calls := x.Referrers()
			if calls == nil {
				return false
			}
			for _, call := range *calls {
				if !directInvocation(call, x) {
					return false
				}
			}
			fn := x.Fn.(*ssa.Function)
			for i, binding := range x.Bindings {
				if binding == addr && !localAddress(fn.FreeVars[i], seen) {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

// booleanValue resolves only constants and snapshots of known private locals.
// Unknown conditions still require analysis of both successors.
func (l *lockState) booleanValue(v ssa.Value) (bool, bool) {
	switch x := l.bound(v).(type) {
	case *ssa.Const:
		if x.Value != nil && x.Value.Kind() == constant.Bool {
			return constant.BoolVal(x.Value), true
		}
	case *ssa.UnOp:
		if x.Op == token.NOT {
			value, known := l.booleanValue(x.X)
			return !value, known
		}
		value := l.loaded[x]
		return value.boolean, value.knownBoolean
	}
	return false, false
}

// initialContents identifies what the address key held at function entry.
func initialContents(key string, obj types.Object) valueIdentity {
	return valueIdentity{key: fmt.Sprintf("*(%s)", key), object: obj}
}

// loadKeyAndObject resolves loads from both SSA addresses and guard paths.
func (l *lockState) loadKeyAndObject(key string, obj types.Object) (string, types.Object) {
	if value, ok := l.stored[key]; ok {
		return value.key, value.object
	}
	value := initialContents(key, obj)
	if l.unknownMemory {
		value.key = fmt.Sprintf("{memory:%d}", l.memoryIDs.Add(1))
	}
	l.modify()
	l.stored[key] = value
	return value.key, value.object
}

// load snapshots the value when the instruction executes. A deferred argument
// must not be reloaded from its original address when the defer later runs.
func (l *lockState) load(inst *ssa.UnOp) {
	key, obj := l.valueAndObject(inst.X)
	value := l.snapshot(key, obj, inst.Type())
	l.modify()
	l.loaded[inst] = value
}

// returnFrom imports a synchronous callee's effects while preserving the
// caller's evaluated values, bindings and pending defers.
func (l *lockState) returnFrom(other *lockState) {
	if other == nil {
		return
	}
	bindings, loaded, defers := l.bindings, l.loaded, l.defers
	*l = *other.fork()
	l.bindings, l.loaded, l.defers = bindings, loaded, defers
}

// intersect retains only facts established on both normal return paths.
func (l *lockState) intersect(other *lockState) {
	l.modify()
	maps.DeleteFunc(l.lockedMutexes, func(key string, info lockInfo) bool {
		otherInfo, ok := other.lockedMutexes[key]
		return !ok || info.exclusive != otherInfo.exclusive
	})
	maps.DeleteFunc(l.aliases, func(key, value string) bool { return other.aliases[key] != value })
	l.intersectValues(other)
}

// contains reports whether the address key is known to hold value.
func (l *lockState) contains(key string, value valueIdentity) bool {
	if stored, ok := l.stored[key]; ok {
		return stored == value
	}
	return !l.unknownMemory && value == initialContents(key, value.object)
}

// intersectValues retains the known values shared by both paths.
func (l *lockState) intersectValues(other *lockState) {
	l.modify()
	maps.DeleteFunc(l.bindings, func(key, value ssa.Value) bool { return other.bindings[key] != value })
	// Once any memory facts disagree, missing entries cannot mean untouched
	// initial contents. Cached reads that agree remain valid across the join.
	disagree := l.unknownMemory || other.unknownMemory
	for key, value := range other.stored {
		disagree = disagree || !l.contains(key, value)
	}
	maps.DeleteFunc(l.stored, func(key string, value valueIdentity) bool {
		if other.contains(key, value) {
			return false
		}
		disagree = true
		return true
	})
	l.unknownMemory = disagree
	maps.DeleteFunc(l.loaded, func(key ssa.Value, value valueIdentity) bool { return other.loaded[key] != value })
}

// equivalent includes the facts and pending work that can affect analysis of
// subsequent instructions, not just the locks currently held.
func (l *lockState) equivalent(other *lockState) bool {
	return l.isCompatible(other) && maps.Equal(l.aliases, other.aliases) &&
		maps.Equal(l.bindings, other.bindings) && maps.Equal(l.stored, other.stored) &&
		l.unknownMemory == other.unknownMemory && maps.Equal(l.loaded, other.loaded) &&
		slices.Equal(l.defers, other.defers)
}

func (l *lockState) addAlias(left, right resolvedValue) {
	leftKey, _ := left.valueAndObject(l)
	rightKey, _ := right.valueAndObject(l)
	leftRoot := l.aliasKey(leftKey)
	rightRoot := l.aliasKey(rightKey)
	if leftRoot == rightRoot {
		return
	}
	l.modify()
	l.aliases[leftRoot] = rightRoot
	if leftInfo, ok := l.lockedMutexes[leftRoot]; ok {
		if rightInfo, ok := l.lockedMutexes[rightRoot]; ok {
			leftInfo.exclusive = leftInfo.exclusive || rightInfo.exclusive
		}
		l.lockedMutexes[rightRoot] = leftInfo
		delete(l.lockedMutexes, leftRoot)
	}
}

func (l *lockState) aliasKey(key string) string {
	for {
		parent, ok := l.aliases[key]
		if !ok {
			return key
		}
		key = parent
	}
}

// isSubset indicates other holds all the locks held by l.
func (l *lockState) isSubset(other *lockState) bool {
	for k, info := range l.lockedMutexes {
		otherInfo, otherOk := other.lockedMutexes[k]
		if !otherOk {
			return false
		}
		// Accept weaker locks as a subset.
		if info.exclusive && !otherInfo.exclusive {
			return false
		}
	}
	return true
}

// count indicates the number of locks held.
func (l *lockState) count() int {
	return len(l.lockedMutexes)
}

// isCompatible returns true if the states are compatible.
func (l *lockState) isCompatible(other *lockState) bool {
	return l.isSubset(other) && other.isSubset(l)
}

// hasSameLocks compares returned lock sets without requiring identical alias
// representatives. It does not change either state and must not be used to
// decide whether a basic block can be skipped.
func (l *lockState) hasSameLocks(other *lockState) bool {
	if l.count() != other.count() {
		return false
	}
	if l.isCompatible(other) {
		return true
	}

	// Match classes through keys held in both states. Require a one-to-one
	// match instead of merging aliases discovered on different paths.
	matches := make(map[string]string, l.count())
	used := make(map[string]struct{}, other.count())
	match := func(key string) bool {
		left, right := l.aliasKey(key), other.aliasKey(key)
		leftInfo, leftHeld := l.lockedMutexes[left]
		rightInfo, rightHeld := other.lockedMutexes[right]
		if !leftHeld || !rightHeld {
			return true
		}
		if leftInfo.exclusive != rightInfo.exclusive {
			return false
		}
		if previous, ok := matches[left]; ok {
			return previous == right
		}
		if _, ok := used[right]; ok {
			return false
		}
		matches[left] = right
		used[right] = struct{}{}
		return true
	}
	for key := range l.lockedMutexes {
		if !match(key) {
			return false
		}
	}
	// Every other member of a held class appears as an alias key.
	for key := range l.aliases {
		if !match(key) {
			return false
		}
	}
	return len(matches) == l.count()
}

// elemType is a type that implements the Elem function.
type elemType interface {
	Elem() types.Type
}

// possibleTypes returns underlying types that include the type of each value of
// typ, which can be a type parameter. It returns nil if there is no such list.
func possibleTypes(typ types.Type) []types.Type {
	constraint, ok := typ.Underlying().(*types.Interface)
	if !ok {
		return []types.Type{typ.Underlying()}
	}
	// A type argument satisfies every embedded element, so one is sufficient.
	for embedded := range constraint.EmbeddedTypes() {
		union, ok := embedded.(*types.Union)
		if !ok {
			if possible := possibleTypes(embedded); possible != nil {
				return possible
			}
			continue
		}
		var all []types.Type
		for term := range union.Terms() {
			possible := possibleTypes(term.Type())
			if possible == nil {
				all = nil
				break
			}
			all = append(all, possible...)
		}
		if all != nil {
			return all
		}
	}
	return nil
}

// canBeArray reports whether a value of typ, which can be a type parameter, can
// be an array with elements that the code accesses.
func canBeArray(typ types.Type) bool {
	return slices.ContainsFunc(possibleTypes(typ), func(possible types.Type) bool {
		_, ok := possible.(*types.Array)
		return ok
	})
}

// integerType returns the integer type that represents a value of an underlying
// type, or nil. An address converts to uintptr without a change.
func integerType(typ types.Type) *types.Basic {
	switch x := typ.(type) {
	case *types.Pointer:
		return types.Typ[types.Uintptr]
	case *types.Basic:
		if x.Kind() == types.UnsafePointer {
			return types.Typ[types.Uintptr]
		}
		if x.Info()&types.IsInteger != 0 {
			return x
		}
	}
	return nil
}

// A conversionRule reports whether the analysis can ignore a conversion
// between two integer types.
type conversionRule func(sizes types.Sizes, from, to *types.Basic) bool

// preservesValue accepts a conversion that keeps every value.
func preservesValue(sizes types.Sizes, from, to *types.Basic) bool {
	fromSize, toSize := sizes.Sizeof(from), sizes.Sizeof(to)
	fromUnsigned := from.Info()&types.IsUnsigned != 0
	toUnsigned := to.Info()&types.IsUnsigned != 0
	if fromUnsigned == toUnsigned {
		return fromSize <= toSize
	}
	return fromUnsigned && fromSize < toSize
}

// preservesIndex accepts a conversion that keeps the value of every valid slice
// or array index. A conversion to a type at least as large as int only changes
// the sign, and an access panics for both the negative and the large value.
func preservesIndex(sizes types.Sizes, from, to *types.Basic) bool {
	toSize := sizes.Sizeof(to)
	return preservesValue(sizes, from, to) ||
		toSize >= sizes.Sizeof(types.Typ[types.Int]) && toSize >= sizes.Sizeof(from)
}

// conversionOperand returns the operand of a conversion that can change the
// representation of a value, or nil.
func conversionOperand(v ssa.Value) ssa.Value {
	switch x := v.(type) {
	case *ssa.Convert:
		return x.X
	case *ssa.MultiConvert:
		return x.X
	default:
		return nil
	}
}

// withoutConversions removes the outer conversions of v that rule accepts for
// every type that a type parameter can stand for.
func (l *lockState) withoutConversions(v ssa.Value, rule conversionRule) ssa.Value {
	v = l.bound(v)
	if x, ok := v.(*ssa.ChangeType); ok {
		return l.withoutConversions(x.X, rule)
	}
	operand := conversionOperand(v)
	if operand == nil {
		return v
	}
	operand = l.withoutConversions(operand, rule)
	if types.Identical(operand.Type(), v.Type()) {
		return operand
	}
	fromTypes, toTypes := possibleTypes(operand.Type()), possibleTypes(v.Type())
	if fromTypes == nil || toTypes == nil {
		return v
	}
	for _, fromType := range fromTypes {
		for _, toType := range toTypes {
			from, to := integerType(fromType), integerType(toType)
			if from == nil || to == nil || !rule(l.valueIDs.sizes, from, to) {
				return v
			}
		}
	}
	return operand
}

// conversionName identifies the target type of a conversion to a basic type or
// to a comparable type parameter. It returns "" for other types: a conversion to
// a slice allocates memory each time.
func conversionName(to types.Type) string {
	if param, ok := types.Unalias(to).(*types.TypeParam); ok && types.Comparable(to) {
		return "type parameter " + param.Obj().Name()
	}
	if basic, ok := to.Underlying().(*types.Basic); ok {
		// Typ has one name for types with an alias, such as uint8 and byte.
		return types.Typ[basic.Kind()].Name()
	}
	return ""
}

// valueAndObject returns a string for a given value, along with a source level
// object (if available and relevant).
//
// This decomposes the value into the simplest possible representation in terms
// of parameters, free variables and globals. During resolution, stored values
// may be transferred, as well as bound free variables.
//
// The analysis takes values with the same string as equal, so values that can
// differ need different strings, except as the README notes. Equal values with
// different strings can cause a false report, or hide a write or a second lock
// through the other value.
//
// Nil may not be passed here.
func (l *lockState) valueAndObject(v ssa.Value) (string, types.Object) {
	v = l.withoutConversions(v, preservesValue)
	switch x := v.(type) {
	case *ssa.Parameter:
		// An unbound callback parameter is not a caller parameter with
		// the same name. Explicit argument bindings were followed above.
		if ids := l.valueIDs; ids != nil && x.Parent() != ids.root {
			return fmt.Sprintf("{param:%s#%d}", x.Name(), ids.idFor(x)), x.Object()
		}
		return fmt.Sprintf("{param:%s}", x.Name()), x.Object()
	case *ssa.Global:
		return globalLockKey(x.Pkg.Pkg.Path(), x.Name()), x.Object()
	case *ssa.FreeVar:
		// FreeVar does not have a corresponding source-level object
		// that we can return here.
		return fmt.Sprintf("{freevar:%s}", x.Name()), nil
	case *ssa.Const:
		// Each occurrence of a constant can be a separate Const. Value is nil
		// for a zero value that is not a constant in Go, such as nil.
		if x.Value != nil {
			return x.Value.ExactString(), nil
		}
	case *ssa.Convert, *ssa.MultiConvert:
		// Equal operands give equal results. The operand can be a slice whose
		// elements changed since an earlier conversion. That is not tracked,
		// because it would require a new identity for each m[string(b)].
		if name := conversionName(x.Type()); name != "" {
			s, _ := l.valueAndObject(conversionOperand(x))
			return fmt.Sprintf("{%s(%s)}", name, s), nil
		}
	case *ssa.UnOp:
		if value, ok := l.loaded[x]; ok {
			return value.key, value.object
		}
	case *ssa.Field:
		structType, ok := resolveStruct(x.X.Type())
		if !ok {
			// This should not happen.
			panic(fmt.Sprintf("structType not available for struct: %#v", x.X))
		}
		fieldObj := structType.Field(x.Field)
		s, _ := l.valueAndObject(x.X)
		return l.loadKeyAndObject(fieldKey(s, fieldObj), fieldObj)
	case *ssa.FieldAddr:
		structType, ok := resolveStruct(x.X.Type())
		if !ok {
			// This should not happen.
			panic(fmt.Sprintf("structType not available for struct: %#v", x.X))
		}
		fieldObj := structType.Field(x.Field)
		s, _ := l.valueAndObject(x.X)
		return fieldKey(s, fieldObj), fieldObj
	case *ssa.Index:
		return l.elementKey(x.X, l.withoutConversions(x.Index, preservesIndex)), nil
	case *ssa.IndexAddr:
		return fmt.Sprintf("&(%s)", l.elementKey(x.X, l.withoutConversions(x.Index, preservesIndex))), nil
	case *ssa.Lookup:
		if value, ok := l.loaded[x]; ok {
			return value.key, value.object
		}
	case *ssa.Extract:
		if lookup, ok := x.Tuple.(*ssa.Lookup); ok && x.Index == 0 {
			return l.valueAndObject(lookup)
		}
		s, _ := l.valueAndObject(x.Tuple)
		return fmt.Sprintf("%s[%d]", s, x.Index), nil
	}

	// In the case of any other type (e.g. this may be an alloc, a return
	// value, etc.), return a deterministic identifier for the Value.
	// This will be unique within the ssa graph, and deterministic across runs.
	if l.valueIDs != nil {
		return fmt.Sprintf("{%T:%d}", v, l.valueIDs.idFor(v)), nil
	}
	return fmt.Sprintf("{%T}", v), nil
}

// String returns the full lock state.
func (l *lockState) String() string {
	if l.count() == 0 {
		return "no locks held"
	}
	keys := make([]string, 0, len(l.lockedMutexes))
	for k, info := range l.lockedMutexes {
		// Include the exclusive status of each lock.
		keys = append(keys, fmt.Sprintf("%s %s", k, exclusiveStr(info.exclusive)))
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

// pushDefer pushes a defer onto the stack.
func (l *lockState) pushDefer(d *ssa.Defer) {
	l.modify()
	l.defers = append(l.defers, d)
}

// popDefer pops a defer from the stack.
func (l *lockState) popDefer() *ssa.Defer {
	// Does not technically modify the underlying slice.
	count := len(l.defers)
	if count == 0 {
		return nil
	}
	d := l.defers[count-1]
	l.defers = l.defers[:count-1]
	return d
}
