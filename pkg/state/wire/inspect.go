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

package wire

import (
	"fmt"
	"io"
	"math"
)

// ExpectUint consumes the given sequence of unsigned integers or panics.
func (r *Reader) ExpectUint(values ...Uint) {
	for _, want := range values {
		if got := loadUint(r); got != want {
			panic(fmt.Errorf("got %d, want %d in slice record", got, want))
		}
	}
}

// ExpectString consumes a length-prefixed string matching want or panics.
func (r *Reader) ExpectString(want string) {
	r.ExpectUint(Uint(len(want)))
	for i := 0; i < len(want); i++ {
		if r.readByte() != want[i] {
			panic(fmt.Errorf("expected %q in slice record", want))
		}
	}
}

// SkipString consumes a length-prefixed string without allocating it.
// Like Load, it panics on error.
func (r *Reader) SkipString() {
	n := loadUint(r)
	if n > math.MaxInt64 {
		panic(fmt.Errorf("invalid string length %d", n))
	}
	if _, err := io.CopyN(io.Discard, r, int64(n)); err != nil {
		panic(err)
	}
}

// LoadStructSliceLength consumes a root with a single slice of string-only
// structs in the order written by the wire engine. It panics on error.
func LoadStructSliceLength(r *Reader, objects uint64, root, elem Type) uint64 {
	if objects != 1 && objects != 2 {
		panic(fmt.Errorf("unexpected slice graph object count %d", objects))
	}
	for _, t := range []Type{root, elem}[:objects] {
		r.ExpectUint(typeType)
		r.ExpectString(t.Name)
		r.ExpectUint(Uint(len(t.Fields)))
		for _, field := range t.Fields {
			r.ExpectString(field)
		}
	}
	r.ExpectUint(typeUint, 1, typeStruct, 1)
	if objects == 1 {
		r.ExpectUint(typeNil)
		return 0
	}
	r.ExpectUint(typeSlice)
	length, capacity := loadUint(r), loadUint(r)
	if length == 0 || length > capacity || capacity > math.MaxInt {
		panic(fmt.Errorf("invalid slice length %d for capacity %d", length, capacity))
	}
	// Direct reference to the backing array.
	r.ExpectUint(2, 0)
	r.ExpectUint(typeUint, 2, typeArray, capacity, typeStruct)
	for range capacity {
		r.ExpectUint(2)
		if len(elem.Fields) > 1 {
			r.ExpectUint(typeMultipleObjects, Uint(len(elem.Fields)))
		}
		for range elem.Fields {
			switch tag := loadUint(r); tag {
			case typeNil:
			case typeString:
				r.SkipString()
			default:
				panic(fmt.Errorf("expected a string field, got tag %d", tag))
			}
		}
	}
	return uint64(length)
}
