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
	"encoding/binary"
	"fmt"
	"io"
	"reflect"

	"gvisor.dev/gvisor/pkg/state/wire"
)

// ReadStructSliceLength consumes a saved root whose only field is a slice of
// structs with string fields. It checks the layout emitted by Save without
// constructing objects, looking up stream types, or invoking restore hooks.
func ReadStructSliceLength(r io.Reader, rootType, elemType Type) (length uint64, err error) {
	defer recoverState(&err)
	wr := wire.Reader{Reader: r}
	hdr, err := ReadHeaderMode(&wr)
	if err != nil {
		return 0, err
	}
	if !hdr.Object || hdr.Length == 0 {
		return 0, fmt.Errorf("expected a non-empty object graph")
	}
	root := wire.Type{Name: rootType.StateTypeName(), Fields: rootType.StateFields()}
	elem := wire.Type{Name: elemType.StateTypeName(), Fields: elemType.StateFields()}
	if len(root.Fields) != 1 || len(elem.Fields) == 0 {
		return 0, fmt.Errorf("expected a single slice field and non-empty element struct")
	}
	if !hdr.Graph {
		// The wire header counts objects, not bytes.
		wr.Reader = io.LimitReader(r, maxStreamLength)
		return wire.LoadStructSliceLength(&wr, hdr.Length, root, elem), nil
	}
	if hdr.Length > maxStreamLength {
		return 0, fmt.Errorf("invalid graph length %d", hdr.Length)
	}
	lr := io.LimitedReader{R: r, N: int64(hdr.Length)}
	wr.Reader = &lr
	length = readGraphStructSlice(&wr, root, elem)
	if lr.N != 0 {
		return 0, fmt.Errorf("%d unconsumed bytes in slice graph", lr.N)
	}
	return length, nil
}

func readGraphStructSlice(r *wire.Reader, root, elem wire.Type) uint64 {
	var header [12]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		panic(err)
	}
	if binary.LittleEndian.Uint32(header[:4]) != streamMagic || binary.LittleEndian.Uint64(header[4:]) != schemaFingerprint() {
		Failf("invalid graph magic or schema fingerprint")
	}
	// The only possible second object is the slice's backing array.
	types := wire.LoadUint(r)
	if types != 1 && types != 2 {
		Failf("unexpected slice graph type count %d", types)
	}
	r.ExpectByte(typeNamed)
	r.ExpectString(root.Name)
	if types == 2 {
		r.ExpectByte(typeNamed)
		r.ExpectString(elem.Name)
	}
	r.ExpectUint(wire.Uint(types))
	r.ExpectByte(objKindValue)
	r.ExpectUint(0)
	if types == 1 {
		// No targets and a nil slice.
		r.ExpectUint(0, 0)
		return 0
	}
	r.ExpectByte(objKindArray)
	r.ExpectUint(1)
	capacity := wire.LoadUint(r)
	// One target at the start of object 1.
	r.ExpectUint(1, 2<<1)
	length := wire.LoadUint(r) - 1
	elemSize := uint64(reflect.TypeFor[string]().Size()) * uint64(len(elem.Fields))
	if length == 0 || length > capacity || capacity > maxDecodeObjectBytes/elemSize {
		Failf("invalid slice length %d for capacity %d", length, capacity)
	}
	// One chunk covering the live elements, not the spare capacity.
	r.ExpectUint(wire.Uint(capacity-length), 0)
	r.ExpectUint(1, 0, wire.Uint(length))
	for range length {
		for range elem.Fields {
			r.SkipString()
		}
	}
	return length
}
