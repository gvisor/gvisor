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

package state

import (
	"context"
	"fmt"
	"io"
	"reflect"
	"slices"
	"sort"
	"testing"
)

func TestHashTypeSigDistinguishesInterfaces(t *testing.T) {
	ifaceA := reflect.TypeFor[interface{ Read([]byte) (int, error) }]()
	ifaceB := reflect.TypeFor[interface{ Write([]byte) (int, error) }]()
	ifaceC := reflect.TypeFor[interface {
		Read([]byte) (int, error)
		Close() error
	}]()
	namedReader := reflect.TypeFor[io.Reader]()
	namedReadCloser := reflect.TypeFor[io.ReadCloser]()
	empty := reflect.TypeFor[any]()

	hA1 := hashTypeSig(fnvOffset, ifaceA, 0, nil)
	hA2 := hashTypeSig(fnvOffset, ifaceA, 0, nil)
	if hA1 != hA2 {
		t.Fatalf("hashTypeSig not deterministic: %#x != %#x", hA1, hA2)
	}

	hashes := map[string]uint64{
		"ifaceA":          hA1,
		"ifaceB":          hashTypeSig(fnvOffset, ifaceB, 0, nil),
		"ifaceC":          hashTypeSig(fnvOffset, ifaceC, 0, nil),
		"namedReader":     hashTypeSig(fnvOffset, namedReader, 0, nil),
		"namedReadCloser": hashTypeSig(fnvOffset, namedReadCloser, 0, nil),
		"empty":           hashTypeSig(fnvOffset, empty, 0, nil),
	}
	seen := make(map[uint64]string, len(hashes))
	for label, h := range hashes {
		if prev, dup := seen[h]; dup {
			t.Errorf("interface hash collision between %s and %s: %#x", prev, label, h)
		}
		seen[h] = label
	}
}

// sigUnexportedIface exercises unexported interface methods.
type sigUnexportedIface interface{ unexported() }

// sigGenericIface exercises instantiated generic interfaces.
type sigGenericIface[T any] interface {
	Get() T
	Set(T)
}

// sigRecursiveIface exercises recursive interface method signatures.
type sigRecursiveIface interface {
	M(sigRecursiveIface) error
}

// sigVariadicIface exercises variadic interface methods.
type sigVariadicIface interface {
	V(string, ...int) (map[string]int, error)
}

// sigMixedIface exercises an interface mixing exported and unexported methods.
type sigMixedIface interface {
	io.Reader
	sigUnexportedIface
}

// sigCycleA and sigCycleB exercise mutually recursive interface methods.
type sigCycleA interface{ M(sigCycleB) }
type sigCycleB interface{ N(sigCycleA) }

// hashTypeSigReflectMethod is the pre-change hashTypeSig, kept as a reference.
// It walks interface methods through reflect.Type.Method. Production code must
// produce identical hashes without calling it.
func hashTypeSigReflectMethod(h uint64, t reflect.Type, depth int, seen []reflect.Type) uint64 {
	h = hashUint(h, uint64(t.Kind()))
	h = hashUint(h, uint64(t.Size()))
	h = hashStr(h, t.PkgPath())
	h = hashStr(h, t.Name())
	if depth >= 32 {
		return h
	}
	if t.Name() != "" {
		if depth > 0 && t.Kind() == reflect.Struct {
			return h
		}
		if slices.Contains(seen, t) {
			return h
		}
		seen = append(seen, t)
	}
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice:
		return hashTypeSigReflectMethod(h, t.Elem(), depth+1, seen)
	case reflect.Array:
		return hashTypeSigReflectMethod(hashUint(h, uint64(t.Len())), t.Elem(), depth+1, seen)
	case reflect.Map:
		return hashTypeSigReflectMethod(hashTypeSigReflectMethod(h, t.Key(), depth+1, seen), t.Elem(), depth+1, seen)
	case reflect.Struct:
		n := t.NumField()
		h = hashUint(h, uint64(n))
		for i := 0; i < n; i++ {
			f := t.Field(i)
			h = hashStr(h, f.Name)
			h = hashUint(h, uint64(f.Offset))
			h = hashStr(h, string(f.Tag))
			h = hashTypeSigReflectMethod(h, f.Type, depth+1, seen)
		}
		return h
	case reflect.Interface:
		n := t.NumMethod()
		h = hashUint(h, uint64(n))
		if depth >= 31 {
			return h
		}
		for i := 0; i < n; i++ {
			m := t.Method(i)
			h = hashStr(h, m.PkgPath)
			h = hashStr(h, m.Name)
			if m.Type != nil {
				h = hashTypeSigReflectMethod(h, m.Type, max(depth+1, 30), seen)
			}
		}
		return h
	case reflect.Func:
		var variadic uint64
		if t.IsVariadic() {
			variadic = 1
		}
		h = hashUint(h, variadic)
		in := t.NumIn()
		h = hashUint(h, uint64(in))
		for i := 0; i < in; i++ {
			h = hashTypeSigReflectMethod(h, t.In(i), depth+1, seen)
		}
		out := t.NumOut()
		h = hashUint(h, uint64(out))
		for i := 0; i < out; i++ {
			h = hashTypeSigReflectMethod(h, t.Out(i), depth+1, seen)
		}
		return h
	case reflect.Chan:
		return hashTypeSigReflectMethod(hashUint(h, uint64(t.ChanDir())), t.Elem(), depth+1, seen)
	case reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128,
		reflect.String, reflect.UnsafePointer:
		return h
	default:
		panic(fmt.Sprintf("unexpected reflect.Kind: %v (%v)", t.Kind(), t))
	}
}

// TestHashTypeSigMatchesReflectMethod checks the direct walk of runtime
// interface metadata against the reflect.Type.Method implementation it
// replaced. The corpus covers named and anonymous interfaces, embedded and
// unexported methods, instantiated generics, self-recursive and mutually
// recursive signatures, variadic methods, and interfaces nested in
// containers, at depths straddling the interface cutoff where method names
// stop being hashed at depth 31.
func TestHashTypeSigMatchesReflectMethod(t *testing.T) {
	types := []reflect.Type{
		reflect.TypeFor[any](),
		reflect.TypeFor[io.Reader](),
		reflect.TypeFor[io.ReadCloser](),
		reflect.TypeFor[io.ReadWriter](),
		reflect.TypeFor[io.ReadSeekCloser](),
		reflect.TypeFor[io.Writer](),
		reflect.TypeFor[error](),
		reflect.TypeFor[fmt.Stringer](),
		reflect.TypeFor[fmt.Formatter](),
		reflect.TypeFor[sort.Interface](),
		reflect.TypeFor[context.Context](),
		reflect.TypeFor[reflect.Type](),
		reflect.TypeFor[interface{ Foo() }](),
		reflect.TypeFor[interface{ Foo(int) string }](),
		reflect.TypeFor[interface{ Bar() }](),
		reflect.TypeFor[interface{ Read([]byte) (int, error) }](),
		reflect.TypeFor[interface {
			io.Reader
			io.Closer
		}](),
		reflect.TypeFor[sigUnexportedIface](),
		reflect.TypeFor[sigGenericIface[string]](),
		reflect.TypeFor[sigRecursiveIface](),
		reflect.TypeFor[sigVariadicIface](),
		reflect.TypeFor[interface{ sigUnexportedIface }](),
		reflect.TypeFor[sigMixedIface](),
		reflect.TypeFor[sigCycleA](),
		reflect.TypeFor[sigCycleB](),
		reflect.TypeFor[[]interface{ Foo(int) }](),
		reflect.TypeFor[map[interface{ A() }]interface{ B() }](),
		reflect.TypeFor[chan interface{ C() }](),
		reflect.TypeFor[func(interface{ A() }) interface{ B() }](),
		reflect.TypeFor[[3]interface{ D() }](),
		reflect.TypeFor[*interface{ E() }](),
		reflect.TypeFor[[][][]map[string][]*interface{ E() }](),
	}
	seeds := [][]reflect.Type{
		nil,
		{reflect.TypeFor[io.Reader]()},
		{reflect.TypeFor[sigRecursiveIface](), reflect.TypeFor[sigUnexportedIface]()},
	}
	for _, typ := range types {
		for _, seed := range seeds {
			for _, depth := range []int{0, 1, 2, 29, 30, 31, 32, 33} {
				want := hashTypeSigReflectMethod(fnvOffset, typ, depth, seed)
				if got := hashTypeSig(fnvOffset, typ, depth, seed); got != want {
					t.Errorf("hashTypeSig(%v, depth=%d, seedlen=%d) = %#x, want %#x", typ, depth, len(seed), got, want)
				}
			}
		}
	}
}
