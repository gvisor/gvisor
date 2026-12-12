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
	"errors"
	"fmt"
	"io"
	"math"
)

const (
	maxInspectionDepth  = 256
	maxInspectionValues = 16 << 20
	maxImplicitValues   = 1 << 16
)

type InspectionDecoder struct {
	r        Reader
	values   Uint
	implicit Uint
}

func NewInspectionDecoder(r io.Reader) *InspectionDecoder {
	return &InspectionDecoder{r: Reader{Reader: r}}
}

func (d *InspectionDecoder) Load() (obj Object, err error) {
	defer func() {
		switch v := recover().(type) {
		case nil:
		case error:
			err = v
		default:
			err = fmt.Errorf("invalid wire object: %v", v)
		}
	}()
	d.reserve(1, 1)
	return d.payload(loadUint(&d.r), maxInspectionDepth), nil
}

var errInspectionDepth = errors.New("wire nesting exceeds inspection limit")

func (d *InspectionDecoder) reserve(count, width Uint) {
	if count > (maxInspectionValues-d.values)/width {
		panic(fmt.Errorf("wire collection length %d exceeds inspection limit", count))
	}
	d.values += count * width
}

func (d *InspectionDecoder) repeatedTag(count Uint) Uint {
	tag := loadUint(&d.r)
	if tag == typeNil || tag == typeNoObjects {
		if count > maxImplicitValues-d.implicit {
			panic(fmt.Errorf("too many implicit wire values: %d", count))
		}
		d.implicit += count
	}
	return tag
}

func (d *InspectionDecoder) payload(tag Uint, depth int) Object {
	if depth == 0 {
		panic(errInspectionDepth)
	}
	r := &d.r
	switch tag {
	case typeString:
		s := String(r.inspectString(loadUint(r)))
		return &s
	case typeType:
		t := &Type{Name: r.inspectString(loadUint(r))}
		count := loadUint(r)
		d.reserve(count, 1)
		for range count {
			t.Fields = append(t.Fields, r.inspectString(loadUint(r)))
		}
		return t
	case typeArray:
		a := &Array{}
		count := loadUint(r)
		if count == 0 {
			return a
		}
		d.reserve(count, 1)
		elem := d.repeatedTag(count)
		for range count {
			a.Contents = append(a.Contents, d.payload(elem, depth-1))
		}
		return a
	case typeMap:
		m := &Map{}
		count := loadUint(r)
		if count == 0 {
			return m
		}
		d.reserve(count, 2)
		key := d.repeatedTag(count)
		m.Keys = append(m.Keys, d.payload(key, depth-1))
		value := d.repeatedTag(count)
		m.Values = append(m.Values, d.payload(value, depth-1))
		for i := Uint(1); i < count; i++ {
			m.Keys = append(m.Keys, d.payload(key, depth-1))
			m.Values = append(m.Values, d.payload(value, depth-1))
		}
		return m
	case typeMultipleObjects:
		count := loadUint(r)
		d.reserve(count, 1)
		var fields multipleObjects
		for range count {
			fields = append(fields, d.payload(loadUint(r), depth-1))
		}
		return &fields
	case typeStruct:
		id := TypeID(loadUint(r))
		return &Struct{TypeID: id, fields: d.payload(loadUint(r), depth-1)}
	case typeInterface:
		typ := loadType(r, depth)
		return &Interface{Type: typ, Value: d.payload(loadUint(r), depth-1)}
	case typeRef:
		ref := d.reference(depth)
		return &ref
	case typeSlice:
		length, capacity := loadUint(r), loadUint(r)
		return &Slice{Length: length, Capacity: capacity, Ref: d.reference(depth)}
	default:
		return loadScalar(r, tag)
	}
}

func (d *InspectionDecoder) reference(depth int) Ref {
	r := &d.r
	ref := Ref{Root: loadUint(r)}
	count := loadUint(r)
	if count == 0 {
		return ref
	}
	d.reserve(count, 1)
	for range count {
		dot := loadInt(r)
		if dot >= 0 {
			ref.Dots = append(ref.Dots, Index(dot))
		} else {
			name := FieldName(r.inspectString(Uint(-dot)))
			ref.Dots = append(ref.Dots, &name)
		}
	}
	ref.Type = loadType(r, depth)
	return ref
}

func (r *Reader) ExpectByte(want byte) {
	if got := r.readByte(); got != want {
		panic(fmt.Errorf("got byte %d, want %d in slice record", got, want))
	}
}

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
