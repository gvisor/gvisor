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
	"encoding/hex"
	"fmt"
	"html"
	"io"
	"reflect"
	"sort"
	"strings"
	"unsafe"
)

// PrintGraph prints a single graph-engine object graph from data, as text or
// HTML.
//
// Since streams don't describe the types of fields, they can only be printed
// by the binary that saved them. Objects are decoded without running their
// load callbacks.
func PrintGraph(w io.Writer, data []byte, graph uint64, asHTML bool) (err error) {
	defer recoverState(&err)
	ds := graphDecodeState{ctx: context.Background(), in: decBuf{b: data}, noCallbacks: true}
	ds.printArrays = &printArrays{
		targets: make(map[uint64]printArrayRef),
		refs:    make(map[unsafe.Pointer]printArrayRef),
		chunks:  make(map[*decObject][]printChunk),
		maps:    make(map[unsafe.Pointer][]printMapEntry),
	}
	d := &ds.in
	if magic := d.uint32(); magic != streamMagic {
		return stateError(fmt.Errorf("invalid stream: bad magic %#x", magic))
	}
	if f := d.uint64(); f != schemaFingerprint() {
		return stateError(fmt.Errorf("the state was saved by a binary with different types"))
	}
	ds.readTypes()
	pos := d.pos
	d.count(1)
	if d.byte()&^objInexact != objKindValue {
		return stateError(fmt.Errorf("invalid root object"))
	}
	rootType := ds.typeAt(d.uvarint())
	if rootType.kind != reflect.Array && uint64(rootType.size) > maxDecodeObjectBytes {
		return stateError(fmt.Errorf("root object %v (%d bytes) exceeds limit", rootType.typ, rootType.size))
	}
	d.pos = pos
	ds.readObjects(nil, rootType)
	ds.readTargets()
	ds.decodeObjects()
	if d.pos != len(d.b) {
		return stateError(fmt.Errorf("%d bytes of trailing data", len(d.b)-d.pos))
	}

	p := printer{w: w, ds: &ds, graph: int(graph), html: asHTML}
	p.index()
	for i := range ds.objs {
		name := p.objName(i)
		if asHTML {
			if err := p.printf("<a name=\"%s\"></a>", name); err != nil {
				return err
			}
		}
		if err := p.printf("%s = ", name); err != nil {
			return err
		}
		if err := p.object(&ds.objs[i]); err != nil {
			return err
		}
		if err := p.write("\n"); err != nil {
			return err
		}
	}
	return nil
}

type printArrays struct {
	targets map[uint64]printArrayRef
	refs    map[unsafe.Pointer]printArrayRef
	chunks  map[*decObject][]printChunk
	maps    map[unsafe.Pointer][]printMapEntry
}

type printArrayRef struct {
	obj              int32
	off              uintptr
	length, capacity int
}

type printChunk struct {
	start, count uintptr
	values       reflect.Value
}

type printArrayValue struct {
	ti     *typeInfo
	values reflect.Value
}

type printMapEntry struct {
	key, value reflect.Value
}

func (o *decObject) isArray() bool {
	return o.kind == objKindArray || (o.kind == objKindValue && o.ti.kind == reflect.Array)
}

func (ds *graphDecodeState) printArrayTarget(target uint64, elem *typeInfo, count uintptr) printArrayRef {
	ref := ds.printArrays.targets[target]
	o := &ds.objs[ref.obj]
	if ref.off&elem.alignMask != 0 || (elem.size != 0 && count > (o.size-ref.off)/elem.size) {
		Failf("invalid array target %d of %v at offset %d", count, elem.typ, ref.off)
	}
	ds.checkTarget(o, ref.off, elem, count)
	ds.lastRef, ds.refs = ref.obj, ds.refs+1
	if o.inexact {
		ds.noteRef(ref.obj, ref.off, elem)
	}
	return ref
}

func (ds *graphDecodeState) readPrintChunk(o *decObject, ti *typeInfo, start, count uintptr) {
	values := ds.readPrintElems(ti, count)
	chunks := ds.printArrays.chunks
	chunks[o] = append(chunks[o], printChunk{start, count, values})
}

func (ds *graphDecodeState) readPrintValue(ti *typeInfo) reflect.Value {
	if ti.kind == reflect.Array {
		return reflect.ValueOf(&printArrayValue{ti, ds.readPrintElems(ti.elem, ti.length)})
	}
	v := reflect.New(ti.typ)
	ds.decodeValue(ti, v.UnsafePointer())
	return v.Elem()
}

func (ds *graphDecodeState) readPrintElems(ti *typeInfo, count uintptr) reflect.Value {
	if ti.pod && ti.size == 0 {
		count = min(count, 1)
		for ti.kind == reflect.Array {
			count = min(count, ti.length)
			ti = ti.elem
		}
	} else {
		ti, count = leafArray(ti, count)
	}
	d := &ds.in
	if ti.pod && ti.size != 0 {
		b := d.next(int(count * ti.size))
		if ti.kind == reflect.Uint8 {
			return reflect.ValueOf(b)
		}
		values := reflect.MakeSlice(ti.sliceTypeOf(), int(count), int(count))
		copy(unsafe.Slice((*byte)(values.UnsafePointer()), len(b)), b)
		return values
	}
	if ti.kind != reflect.Struct {
		if count > uintptr(len(d.b)-d.pos) {
			Failf("truncated array payload: %d %v elements with %d bytes remaining", count, ti.typ, len(d.b)-d.pos)
		}
		values := reflect.MakeSlice(ti.sliceTypeOf(), int(count), int(count))
		for i := range values.Len() {
			ds.decodeValue(ti, values.Index(i).Addr().UnsafePointer())
		}
		return values
	}
	values := reflect.Zero(ti.sliceTypeOf())
	for range count {
		before := d.pos
		value := ds.readPrintValue(ti)
		values = reflect.Append(values, value)
		if d.pos == before {
			break
		}
	}
	return values
}

func checkPrintKey(key reflect.Value) {
	type fields struct {
		value reflect.Value
		index int
		count int
	}
	var stack []fields
	for {
		if key.Kind() == reflect.Interface {
			key = key.Elem()
		}
		if key.IsValid() {
			typ := key.Type()
			if typ == reflect.TypeFor[*printArrayValue]() {
				a := (*printArrayValue)(key.UnsafePointer())
				typ, key = a.ti.typ, a.values
			}
			if !typ.Comparable() {
				Failf("unhashable map key type %v", typ)
			}
			switch key.Kind() {
			case reflect.Struct:
				stack = append(stack, fields{value: key, count: key.NumField()})
			case reflect.Array, reflect.Slice:
				elem := key.Type().Elem()
				if elem.Size() != 0 && (elem.Kind() == reflect.Interface || elem.Kind() == reflect.Struct || elem.Kind() == reflect.Array) {
					stack = append(stack, fields{value: key, count: key.Len()})
				}
			}
		}
		for len(stack) != 0 && stack[len(stack)-1].index == stack[len(stack)-1].count {
			stack = stack[:len(stack)-1]
		}
		if len(stack) == 0 {
			return
		}
		f := &stack[len(stack)-1]
		if f.value.Kind() == reflect.Struct {
			key = f.value.Field(f.index)
		} else {
			key = f.value.Index(f.index)
		}
		f.index++
	}
}

func (ds *graphDecodeState) readPrintMap(o *decObject) {
	var entries []printMapEntry
	for range o.size {
		before := ds.in.pos
		key := ds.readPrintValue(o.mapType.key)
		checkPrintKey(key)
		value := ds.readPrintValue(o.mapType.elem)
		entries = append(entries, printMapEntry{key, value})
		if ds.in.pos == before {
			break
		}
	}
	ds.printArrays.maps[o.base] = entries
}

// printer prints decoded objects.
type printer struct {
	w     io.Writer
	ds    *graphDecodeState
	graph int
	html  bool
	// byAddr are the non-zero-sized non-map objects, sorted by address.
	byAddr []int
	// zeroObjs maps zero-sized object types to their object index.
	zeroObjs map[reflect.Type]int
	// maps maps map pointers to objects.
	maps map[unsafe.Pointer]int
	// inlineMaps contains the maps that are not objects and are being
	// printed, to stop at cycles.
	inlineMaps map[unsafe.Pointer]struct{}
	arrayStack []printDimension
}

func (p *printer) index() {
	p.maps = make(map[unsafe.Pointer]int)
	p.inlineMaps = make(map[unsafe.Pointer]struct{})
	for i := range p.ds.objs {
		o := &p.ds.objs[i]
		if o.isArray() {
			continue
		}
		if o.kind == objKindMap {
			if o.base != nil {
				p.maps[o.base] = i
			}
			continue
		}
		if o.size == 0 {
			ti := o.ti
			if o.exact != nil {
				ti = o.exact
			}
			if p.zeroObjs == nil {
				p.zeroObjs = make(map[reflect.Type]int)
			}
			if _, ok := p.zeroObjs[ti.typ]; !ok {
				p.zeroObjs[ti.typ] = i
			}
			continue
		}
		p.byAddr = append(p.byAddr, i)
	}
	sort.Slice(p.byAddr, func(i, j int) bool {
		return uintptr(p.ds.objs[p.byAddr[i]].base) < uintptr(p.ds.objs[p.byAddr[j]].base)
	})
}

func (p *printer) objName(i int) string {
	return fmt.Sprintf("g%dr%d", p.graph, i)
}

func (p *printer) link(i int, s string) string {
	if p.html {
		return fmt.Sprintf("<a href=\"#%s\">%s</a>", p.objName(i), html.EscapeString(s))
	}
	return s
}

func (p *printer) text(s string) string {
	if p.html {
		return html.EscapeString(s)
	}
	return s
}

func (p *printer) objectRef(obj int, off uintptr, t reflect.Type) string {
	if off == 0 {
		return p.link(obj, p.objName(obj))
	}
	return p.link(obj, fmt.Sprintf("(*%v)(%s+%d)", t, p.objName(obj), off))
}

// ref returns a reference to the location of type t at addr.
func (p *printer) ref(addr uintptr, t reflect.Type) string {
	if addr == uintptr(zeroSizedPtr()) {
		if obj, ok := p.zeroObjs[t]; ok {
			return p.link(obj, p.objName(obj))
		}
		return p.text(fmt.Sprintf("&%v{}", t))
	}
	i := sort.Search(len(p.byAddr), func(i int) bool {
		return uintptr(p.ds.objs[p.byAddr[i]].base) > addr
	}) - 1
	if i >= 0 {
		obj := p.byAddr[i]
		o := &p.ds.objs[obj]
		if off := addr - uintptr(o.base); off < max(o.size, 1) {
			return p.objectRef(obj, off, t)
		}
	}
	return p.text(fmt.Sprintf("(*%v)(%#x)", t, addr))
}

func (p *printer) indent(depth int) string {
	return strings.Repeat("\t", depth)
}

func (p *printer) write(s string) error {
	_, err := io.WriteString(p.w, s)
	return err
}

func (p *printer) printf(format string, args ...any) error {
	_, err := fmt.Fprintf(p.w, format, args...)
	return err
}

func (p *printer) object(o *decObject) error {
	ti := o.ti
	if o.exact != nil {
		ti = o.exact
	}
	switch o.kind {
	case objKindValue:
		if ti.kind == reflect.Array {
			return p.elements(p.ds.printArrays.chunks[o][0].values, ti.elem, ti.length, 0)
		}
		return p.value(reflect.NewAt(ti.typ, o.base).Elem(), 0)
	case objKindArray:
		chunks := p.ds.printArrays.chunks[o]
		n := o.size / ti.size
		if len(chunks) == 1 && chunks[0].count == n {
			return p.elements(chunks[0].values, ti, n, 0)
		}
		_, width := leafArray(ti, 1)
		var leaves uintptr
		for _, ch := range chunks {
			leaves += uintptr(ch.values.Len())
		}
		if len(chunks) > 1 && leaves == n*width {
			return p.denseChunks(chunks, ti, int(width))
		}
		if err := p.printf("[%d]{", n); err != nil {
			return err
		}
		for i, ch := range chunks {
			if i > 0 {
				if err := p.write(", "); err != nil {
					return err
				}
			}
			if err := p.printf("[%d:%d]: ", ch.start, ch.start+ch.count); err != nil {
				return err
			}
			if err := p.elements(ch.values, ti, ch.count, 0); err != nil {
				return err
			}
		}
		return p.write("}")
	case objKindMap:
		if o.mapType == nil {
			return p.write("map(unreferenced)")
		}
		m := o.base
		return p.mapValue(reflect.NewAt(o.mapType.typ, unsafe.Pointer(&m)).Elem(), 0)
	}
	return nil
}

func (p *printer) denseChunks(chunks []printChunk, ti *typeInfo, width int) error {
	if ti.kind == reflect.Uint8 {
		for _, ch := range chunks {
			if err := p.array(ch.values, 0); err != nil {
				return err
			}
		}
		return nil
	}
	if err := p.write("["); err != nil {
		return err
	}
	for _, ch := range chunks {
		for i := 0; i < ch.values.Len(); i += width {
			if ch.start != 0 || i != 0 {
				if err := p.write(", "); err != nil {
					return err
				}
			}
			var err error
			if ti.kind == reflect.Array {
				err = p.elements(ch.values.Slice(i, i+width), ti.elem, ti.length, 0)
			} else {
				err = p.value(ch.values.Index(i), 0)
			}
			if err != nil {
				return err
			}
		}
	}
	return p.write("]")
}

func (p *printer) value(v reflect.Value, depth int) error {
	switch v.Kind() {
	case reflect.Bool:
		return p.printf("%v", v.Bool())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return p.printf("%d", v.Int())
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return p.printf("%du", v.Uint())
	case reflect.Float32, reflect.Float64:
		return p.printf("%v", v.Float())
	case reflect.Complex64, reflect.Complex128:
		return p.printf("%v", v.Complex())
	case reflect.String:
		return p.write(p.text(fmt.Sprintf("%q", v.String())))
	case reflect.Pointer:
		if v.Type() == reflect.TypeFor[*printArrayValue]() {
			a := v.Interface().(*printArrayValue)
			return p.elements(a.values, a.ti.elem, a.ti.length, depth)
		}
		if v.IsNil() {
			return p.write("nil")
		}
		if ref, ok := p.ds.printArrays.refs[v.UnsafePointer()]; ok {
			return p.write(p.objectRef(int(ref.obj), ref.off, v.Type().Elem()))
		}
		return p.write(p.ref(v.Pointer(), v.Type().Elem()))
	case reflect.Slice:
		if v.IsNil() {
			return p.write("nil")
		}
		if ref, ok := p.ds.printArrays.refs[v.UnsafePointer()]; ok {
			return p.printf("%s[:%d:%d]", p.objectRef(int(ref.obj), ref.off, v.Type().Elem()), ref.length, ref.capacity)
		}
		return p.printf("%s[:%d:%d]", p.ref(v.Pointer(), v.Type().Elem()), v.Len(), v.Cap())
	case reflect.Array:
		return p.array(v, depth)
	case reflect.Map:
		if v.IsNil() {
			return p.write("nil")
		}
		m := v.UnsafePointer()
		if i, ok := p.maps[m]; ok {
			return p.write(p.link(i, p.objName(i)))
		}
		if _, ok := p.inlineMaps[m]; ok {
			return p.write(p.text(fmt.Sprintf("%v{...}", v.Type())))
		}
		p.inlineMaps[m] = struct{}{}
		defer delete(p.inlineMaps, m)
		return p.mapValue(v, depth)
	case reflect.Interface:
		if v.IsNil() {
			return p.write("interface(nil)")
		}
		if v.CanAddr() {
			v = reflect.NewAt(v.Type(), unsafe.Pointer(v.UnsafeAddr())).Elem()
		}
		e := v.Elem()
		typ := e.Type()
		if typ == reflect.TypeFor[*printArrayValue]() {
			typ = e.Interface().(*printArrayValue).ti.typ
		} else if !e.CanAddr() && e.CanInterface() {
			cp := reflect.New(e.Type()).Elem()
			cp.Set(e)
			e = cp
		}
		if err := p.write(p.text(fmt.Sprintf("interface(%v){", typ))); err != nil {
			return err
		}
		if err := p.value(e, depth); err != nil {
			return err
		}
		return p.write("}")
	case reflect.Struct:
		t := v.Type()
		if t == reflect.TypeFor[struct{}]() || t.NumField() == 0 {
			return p.write("struct{}")
		}
		ti := typeInfoOf(t)
		if ti.structKind == structBinary {
			c := reflect.New(t)
			if v.CanAddr() {
				copy(unsafe.Slice((*byte)(c.UnsafePointer()), t.Size()), unsafe.Slice((*byte)(unsafe.Pointer(v.UnsafeAddr())), t.Size()))
			} else if v.CanInterface() {
				c.Elem().Set(v)
			}
			return p.write(p.text(fmt.Sprintf("%v", c.Elem().Interface())))
		}
		if err := p.write(p.text(t.String()) + "{\n"); err != nil {
			return err
		}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if f.Name == "_" {
				continue
			}
			switch f.Tag.Get("state") {
			case "nosave", "manual", "ignore":
				continue
			}
			if err := p.printf("%s%s: ", p.indent(depth+1), f.Name); err != nil {
				return err
			}
			fv := v.Field(i)
			switch fv.Kind() {
			case reflect.Func, reflect.Chan, reflect.UnsafePointer:
				if err := p.write("(not printed)"); err != nil {
					return err
				}
			default:
				if err := p.value(fv, depth+1); err != nil {
					return err
				}
			}
			if err := p.write(",\n"); err != nil {
				return err
			}
		}
		return p.printf("%s}", p.indent(depth))
	default:
		return p.write(p.text(fmt.Sprintf("(%v)", v.Type())))
	}
}

type printDimension struct {
	elem        *typeInfo
	count, next uintptr
}

func (p *printer) elements(values reflect.Value, elem *typeInfo, count uintptr, depth int) error {
	base := len(p.arrayStack)
	p.arrayStack = append(p.arrayStack, printDimension{elem: elem, count: count})
	offset := 0
	for len(p.arrayStack) > base {
		top := len(p.arrayStack) - 1
		d := &p.arrayStack[top]
		if d.next == 0 && d.count > 1 && values.Len() <= 1 {
			if err := p.printf("%d x ", d.count); err != nil {
				return err
			}
			d.count = 1
		}
		if d.elem.kind != reflect.Array {
			end := offset + int(d.count)
			p.arrayStack = p.arrayStack[:top]
			if err := p.array(values.Slice(offset, end), depth); err != nil {
				return err
			}
			offset = end
			continue
		}
		if d.next == 0 {
			if err := p.write("["); err != nil {
				return err
			}
		}
		if d.next == d.count {
			p.arrayStack = p.arrayStack[:top]
			if err := p.write("]"); err != nil {
				return err
			}
			continue
		}
		if d.next != 0 {
			if err := p.write(", "); err != nil {
				return err
			}
		}
		d.next++
		p.arrayStack = append(p.arrayStack, printDimension{elem: d.elem.elem, count: d.elem.length})
	}
	return nil
}

func (p *printer) array(v reflect.Value, depth int) error {
	if v.Type().Elem().Kind() == reflect.Uint8 {
		_, err := hex.NewEncoder(p.w).Write(v.Bytes())
		return err
	}
	if err := p.write("["); err != nil {
		return err
	}
	for i := 0; i < v.Len(); i++ {
		if i > 0 {
			if err := p.write(", "); err != nil {
				return err
			}
		}
		if err := p.value(v.Index(i), depth); err != nil {
			return err
		}
	}
	return p.write("]")
}

func (p *printer) mapValue(v reflect.Value, depth int) error {
	if !v.CanInterface() {
		// Maps reached through unexported fields are read-only, and
		// reflect does not permit copying their entries out. A map value
		// is a single pointer, so rebuild v from it.
		m := v.UnsafePointer()
		v = reflect.NewAt(v.Type(), unsafe.Pointer(&m)).Elem()
	}
	if err := p.write(p.text(v.Type().String()) + "{\n"); err != nil {
		return err
	}
	type mapEntry struct {
		key, val string
	}
	indent := p.indent(depth + 1)
	if entries, ok := p.ds.printArrays.maps[v.UnsafePointer()]; ok {
		for _, entry := range entries {
			if err := p.write(indent); err != nil {
				return err
			}
			if err := p.value(entry.key, depth+1); err != nil {
				return err
			}
			if err := p.write(": "); err != nil {
				return err
			}
			if err := p.value(entry.value, depth+1); err != nil {
				return err
			}
			if err := p.write(",\n"); err != nil {
				return err
			}
		}
		return p.printf("%s}", p.indent(depth))
	}
	entries := make([]mapEntry, 0, v.Len())
	sub := *p
	var kb, eb strings.Builder
	for it := v.MapRange(); it.Next(); {
		k := reflect.New(v.Type().Key()).Elem()
		e := reflect.New(v.Type().Elem()).Elem()
		k.SetIterKey(it)
		e.SetIterValue(it)
		kb.Reset()
		eb.Reset()
		sub.w = &kb
		if err := sub.value(k, depth+1); err != nil {
			return err
		}
		sub.w = &eb
		if err := sub.value(e, depth+1); err != nil {
			return err
		}
		entries = append(entries, mapEntry{key: kb.String(), val: eb.String()})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].key != entries[j].key {
			return entries[i].key < entries[j].key
		}
		return entries[i].val < entries[j].val
	})
	for _, entry := range entries {
		if err := p.printf("%s%s: %s,\n", indent, entry.key, entry.val); err != nil {
			return err
		}
	}
	return p.printf("%s}", p.indent(depth))
}
