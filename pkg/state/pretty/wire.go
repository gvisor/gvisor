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

package pretty

import (
	"fmt"
	"io"
	"strings"

	"gvisor.dev/gvisor/pkg/state/wire"
)

func (p *printer) formatType(t wire.TypeSpec, graph uint64) string {
	var out strings.Builder
	var pending []wire.TypeSpec
	for {
		switch x := t.(type) {
		case wire.TypeID:
			tag := fmt.Sprintf("g%dt%d", graph, x)
			if p.html {
				fmt.Fprintf(&out, "<a href=\"#%s\">", tag)
			}
			out.WriteString(tag)
			if spec, ok := p.typeSpecs[tag]; ok {
				out.WriteByte('=')
				out.WriteString(p.escape(spec.Name))
			} else {
				out.WriteString("!missing-type-spec")
			}
			if p.html {
				out.WriteString("</a>")
			}
		case wire.TypeSpecNil:
		case *wire.TypeSpecPointer:
			out.WriteString("(*")
			pending = append(pending, nil)
			t = x.Type
			continue
		case *wire.TypeSpecArray:
			fmt.Fprintf(&out, "[%d](", x.Count)
			pending = append(pending, nil)
			t = x.Type
			continue
		case *wire.TypeSpecSlice:
			out.WriteString("([]")
			pending = append(pending, nil)
			t = x.Type
			continue
		case *wire.TypeSpecMap:
			out.WriteString("(map[")
			pending = append(pending, nil, x.Value)
			t = x.Key
			continue
		default:
			panic(fmt.Errorf("unknown type %T", t))
		}
		for len(pending) != 0 && pending[len(pending)-1] == nil {
			out.WriteByte(')')
			pending = pending[:len(pending)-1]
		}
		if len(pending) == 0 {
			return out.String()
		}
		out.WriteByte(']')
		t = pending[len(pending)-1]
		pending = pending[:len(pending)-1]
	}
}

type wireFrame struct {
	obj        wire.Object
	next, last int
}

func (f wireFrame) child() wire.Object {
	i := f.next
	switch x := f.obj.(type) {
	case *wire.Array:
		if i < len(x.Contents) {
			return x.Contents[i]
		}
	case *wire.Struct:
		if i < x.Fields() {
			return *x.Field(i)
		}
	case *wire.Map:
		if i/2 < len(x.Keys) {
			if i%2 == 0 {
				return x.Keys[i/2]
			}
			return x.Values[i/2]
		}
	case *wire.Interface:
		if i == 0 {
			return x.Value
		}
	}
	return nil
}

func (f wireFrame) nonzero() bool {
	switch x := f.obj.(type) {
	case wire.Nil:
		return false
	case *wire.String:
		return *x != ""
	case *wire.Complex64:
		return *x != 0
	case *wire.Complex128:
		return *x != 0
	case *wire.Ref:
		return x.Root != 0
	case *wire.Slice:
		return x.Capacity != 0
	case *wire.Array, *wire.Struct:
		return f.last != 0
	case *wire.Map:
		return len(x.Keys) != 0
	case *wire.Interface:
		_, nilType := x.Type.(wire.TypeSpecNil)
		return !nilType || f.last != 0
	default:
		return true
	}
}

type wirePrinter struct {
	*printer
	w     io.Writer
	graph uint64
	tabs  string
	stack []wireFrame
}

func (p *wirePrinter) arrayEnds(root wire.Object) map[*wire.Array]int {
	var ends map[*wire.Array]int
	p.stack = append(p.stack, wireFrame{obj: root})
	for len(p.stack) != 0 {
		top := len(p.stack) - 1
		f := &p.stack[top]
		if child := f.child(); child != nil {
			f.next++
			p.stack = append(p.stack, wireFrame{obj: child})
			continue
		}
		if a, ok := f.obj.(*wire.Array); ok && f.last < len(a.Contents) {
			if ends == nil {
				ends = make(map[*wire.Array]int)
			}
			ends[a] = f.last
		}
		if top != 0 && f.nonzero() {
			p.stack[top-1].last = p.stack[top-1].next
		}
		p.stack = p.stack[:top]
	}
	return ends
}

func (p *wirePrinter) write(s string) {
	if _, err := io.WriteString(p.w, s); err != nil {
		panic(err)
	}
}

func (p *wirePrinter) line(depth int) {
	if depth > len(p.tabs) {
		p.tabs = strings.Repeat("\t", 2*depth)
	}
	p.write("\n")
	p.write(p.tabs[:depth])
}

func (p *wirePrinter) begin(obj wire.Object, depth int) {
	switch x := obj.(type) {
	case wire.Nil:
		p.write("nil")
	case *wire.String:
		p.write(p.escape(fmt.Sprintf("%q", *x)))
	case *wire.Complex64:
		p.write(fmt.Sprintf("%f+%fi", real(*x), imag(*x)))
	case *wire.Complex128:
		p.write(fmt.Sprintf("%f+%fi", real(*x), imag(*x)))
	case *wire.Ref:
		p.write(p.formatRef(x, p.graph))
	case *wire.Type:
		p.write(fmt.Sprintf("type %s {", p.escape(x.Name)))
		for i, name := range x.Fields {
			p.line(depth + 1)
			p.write(fmt.Sprintf("%d: %s,", i, p.escape(name)))
		}
		p.line(depth)
		p.write("}")
	case *wire.Slice:
		p.write(fmt.Sprintf("%s{len:%d,cap:%d}", p.formatRef(&x.Ref, p.graph), x.Length, x.Capacity))
	case *wire.Array:
		p.write("[")
	case *wire.Struct:
		p.write("struct[")
		p.write(p.formatType(x.TypeID, p.graph))
		p.write("]{")
	case *wire.Map:
		p.write("map{")
	case *wire.Interface:
		p.write("interface[")
		p.write(p.formatType(x.Type, p.graph))
		p.write("]{")
	case wire.Bool, wire.Int, wire.Uint, wire.Float32, wire.Float64:
		p.write(fmt.Sprint(obj))
	default:
		panic(fmt.Errorf("unexpected wire value %T", obj))
	}
}

func (p *wirePrinter) prefix(f wireFrame, depth int) {
	if _, ok := f.obj.(*wire.Interface); ok {
		return
	}
	if _, ok := f.obj.(*wire.Map); ok && f.next%2 != 0 {
		p.write(": ")
		return
	}
	if f.next != 0 {
		p.write(",")
	}
	p.line(depth + 1)
	if s, ok := f.obj.(*wire.Struct); ok {
		spec := p.typeSpecs[fmt.Sprintf("g%dt%d", p.graph, s.TypeID)]
		if spec != nil && f.next < len(spec.Fields) {
			p.write(p.escape(spec.Fields[f.next]))
		} else {
			p.write(fmt.Sprint(f.next))
		}
		p.write(": ")
	}
}

func (p *wirePrinter) object(root wire.Object) {
	ends := p.arrayEnds(root)
	p.stack = append(p.stack, wireFrame{obj: root})
	for len(p.stack) != 0 {
		top := len(p.stack) - 1
		f := &p.stack[top]
		if f.next == 0 {
			p.begin(f.obj, top)
		}
		if a, ok := f.obj.(*wire.Array); ok {
			if end, trim := ends[a]; trim && end == f.next {
				p.prefix(*f, top)
				p.write(fmt.Sprintf("... (%d zeros)", len(a.Contents)-end))
				f.next = len(a.Contents)
			}
		}
		if child := f.child(); child != nil {
			p.prefix(*f, top)
			f.next++
			p.stack = append(p.stack, wireFrame{obj: child})
			continue
		}
		if _, ok := f.obj.(*wire.Interface); !ok && f.next != 0 {
			p.write(",")
			p.line(top)
		}
		switch f.obj.(type) {
		case *wire.Array:
			p.write("]")
		case *wire.Interface, *wire.Map, *wire.Struct:
			p.write("}")
		}
		p.stack = p.stack[:top]
	}
}
