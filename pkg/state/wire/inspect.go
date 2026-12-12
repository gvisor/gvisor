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

type InspectionDecoder struct {
	r           Reader
	OnReference func(Uint)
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
	return d.payload(), nil
}

var errInspectionDepth = errors.New("wire nesting exceeds inspection limit")

func (d *InspectionDecoder) repeatedTag() Uint {
	tag := loadUint(&d.r)
	if tag == typeNil || tag == typeNoObjects {
		panic(fmt.Errorf("invalid zero-payload wire element tag %d", tag))
	}
	return tag
}

type inspectionFrame struct {
	container Object
	remaining Uint
	key, elem Uint
}

func (f *inspectionFrame) next(d *InspectionDecoder) (*Object, Uint) {
	switch x := f.container.(type) {
	case *Array:
		if len(x.Contents) == 0 {
			f.elem = d.repeatedTag()
		}
		f.remaining--
		x.Contents = append(x.Contents, nil)
		return &x.Contents[len(x.Contents)-1], f.elem
	case *Map:
		if len(x.Keys) == len(x.Values) {
			if len(x.Keys) == 0 {
				f.key = d.repeatedTag()
			}
			x.Keys = append(x.Keys, nil)
			return &x.Keys[len(x.Keys)-1], f.key
		}
		if len(x.Values) == 0 {
			f.elem = d.repeatedTag()
		}
		f.remaining--
		x.Values = append(x.Values, nil)
		return &x.Values[len(x.Values)-1], f.elem
	default:
		fields := x.(*multipleObjects)
		f.remaining--
		*fields = append(*fields, nil)
		return &(*fields)[len(*fields)-1], loadUint(&d.r)
	}
}

func (d *InspectionDecoder) payload() Object {
	r := &d.r
	var root Object
	dst, tag := &root, loadUint(r)
	var stack []inspectionFrame
	for {
		switch tag {
		case typeArray, typeMap, typeMultipleObjects:
			count := loadUint(r)
			switch tag {
			case typeArray:
				*dst = &Array{}
			case typeMap:
				*dst = &Map{}
			case typeMultipleObjects:
				*dst = new(multipleObjects)
			}
			if count != 0 {
				stack = append(stack, inspectionFrame{container: *dst, remaining: count})
			}
		case typeStruct:
			s := &Struct{TypeID: TypeID(loadUint(r))}
			*dst = s
			dst, tag = &s.fields, loadUint(r)
			continue
		case typeInterface:
			v := &Interface{Type: r.inspectType()}
			*dst = v
			dst, tag = &v.Value, loadUint(r)
			continue
		default:
			*dst = d.leaf(tag)
		}
		if len(stack) == 0 {
			return root
		}
		top := len(stack) - 1
		dst, tag = stack[top].next(d)
		if stack[top].remaining == 0 {
			stack = stack[:top]
		}
	}
}

func (d *InspectionDecoder) leaf(tag Uint) Object {
	r := &d.r
	switch tag {
	case typeString:
		s := String(r.inspectString(loadUint(r)))
		return &s
	case typeType:
		t := &Type{Name: r.inspectString(loadUint(r))}
		count := loadUint(r)
		for range count {
			t.Fields = append(t.Fields, r.inspectString(loadUint(r)))
		}
		return t
	case typeRef:
		ref := d.reference()
		return &ref
	case typeSlice:
		length, capacity := loadUint(r), loadUint(r)
		if length > capacity || capacity > math.MaxInt {
			panic(fmt.Errorf("invalid slice length %d for capacity %d", length, capacity))
		}
		ref := d.reference()
		if capacity != 0 && ref.Root == 0 {
			panic(fmt.Errorf("nil backing reference for slice with capacity %d", capacity))
		}
		return &Slice{Length: length, Capacity: capacity, Ref: ref}
	default:
		return loadScalar(r, tag)
	}
}

func (r *Reader) inspectType() TypeSpec {
	var root TypeSpec
	dst := &root
	var pending []*TypeSpec
	for {
		switch tag := loadUint(r); tag {
		case typeSpecTypeID:
			*dst = TypeID(loadUint(r))
		case typeSpecPointer:
			p := &TypeSpecPointer{}
			*dst = p
			dst = &p.Type
			continue
		case typeSpecSlice:
			s := &TypeSpecSlice{}
			*dst = s
			dst = &s.Type
			continue
		case typeSpecArray:
			a := &TypeSpecArray{Count: loadUint(r)}
			*dst = a
			dst = &a.Type
			continue
		case typeSpecMap:
			m := &TypeSpecMap{}
			*dst = m
			pending = append(pending, &m.Value)
			dst = &m.Key
			continue
		case typeSpecNil:
			*dst = TypeSpecNil{}
		default:
			panic(fmt.Errorf("unknown header: %d", tag))
		}
		if len(pending) == 0 {
			return root
		}
		dst = pending[len(pending)-1]
		pending = pending[:len(pending)-1]
	}
}

func (d *InspectionDecoder) reference() Ref {
	r := &d.r
	ref := Ref{Root: loadUint(r)}
	if ref.Root != 0 && d.OnReference != nil {
		d.OnReference(ref.Root)
	}
	count := loadUint(r)
	if count == 0 {
		return ref
	}
	for range count {
		dot := loadInt(r)
		if dot >= 0 {
			ref.Dots = append(ref.Dots, Index(dot))
		} else {
			name := FieldName(r.inspectString(Uint(-dot)))
			ref.Dots = append(ref.Dots, &name)
		}
	}
	ref.Type = r.inspectType()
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
