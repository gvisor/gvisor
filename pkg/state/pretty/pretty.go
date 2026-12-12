// Copyright 2018 The gVisor Authors.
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

// Package pretty is a pretty-printer for state streams.
package pretty

import (
	"fmt"
	"html"
	"io"
	"math"
	"reflect"
	"strings"

	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/state/wire"
)

type printer struct {
	html       bool
	graphLimit int
	typeSpecs  map[string]*wire.Type
}

func (p *printer) escape(s string) string {
	if p.html {
		return html.EscapeString(s)
	}
	return s
}

func (p *printer) formatRef(x *wire.Ref, graph uint64) string {
	baseRef := fmt.Sprintf("g%dr%d", graph, x.Root)
	fullRef := baseRef
	if len(x.Dots) > 0 {
		// See wire.Ref; Type valid if Dots non-zero.
		typ := p.formatType(x.Type, graph)
		var buf strings.Builder
		buf.WriteString("(*")
		buf.WriteString(typ)
		buf.WriteString(")(")
		buf.WriteString(baseRef)
		buf.WriteString(")")
		for _, component := range x.Dots {
			switch v := component.(type) {
			case *wire.FieldName:
				buf.WriteString(".")
				buf.WriteString(p.escape(string(*v)))
			case wire.Index:
				fmt.Fprintf(&buf, "[%d]", v)
			default:
				panic(fmt.Sprintf("unreachable: switch should be exhaustive, unhandled case %v", reflect.TypeOf(component)))
			}
		}
		fullRef = buf.String()
	}
	if p.html {
		return fmt.Sprintf("<a href=\"#%s\">%s</a>", baseRef, fullRef)
	}
	return fullRef
}

// printStream is the basic print implementation.
func (p *printer) printStream(w io.Writer, r io.Reader) (err error) {
	wr := wire.Reader{Reader: r}

	if p.html {
		fmt.Fprintf(w, "<pre>")
		defer fmt.Fprintf(w, "</pre>")
	}

	defer func() {
		if r := recover(); r != nil {
			if rErr, ok := r.(error); ok {
				err = rErr // Override return.
				return
			}
			panic(r) // Propagate.
		}
	}()

	p.typeSpecs = make(map[string]*wire.Type)

	for graph := uint64(0); p.graphLimit == 0 || graph < uint64(p.graphLimit); graph++ {
		// Find the first object to begin generation.
		hdr, err := state.ReadHeaderMode(&wr)
		if err == io.EOF {
			if p.graphLimit != 0 {
				return io.ErrUnexpectedEOF
			}
			// Nothing else to do.
			break
		} else if err != nil {
			return err
		}
		if !hdr.Object {
			if p.graphLimit != 0 {
				return fmt.Errorf("expected state graph %d", graph+1)
			}
			if hdr.Length > 0 {
				if _, err := fmt.Fprintf(w, "(%d bytes non-object data)\n", hdr.Length); err != nil {
					return err
				}
				limit := int64(math.MaxInt64)
				if hdr.Length < math.MaxInt64 {
					limit = int64(hdr.Length)
				}
				if _, err := io.Copy(io.Discard, &io.LimitedReader{
					R: r,
					N: limit,
				}); err != nil {
					return err
				}
			}
			continue
		}
		const maxGraphBytes = 4 << 30
		if hdr.Graph {
			if hdr.Length > maxGraphBytes {
				return fmt.Errorf("invalid object graph length %d", hdr.Length)
			}
			lr := io.LimitedReader{R: r, N: int64(hdr.Length)}
			data, err := io.ReadAll(&lr)
			if lr.N != 0 {
				if err == nil {
					err = io.ErrUnexpectedEOF
				}
				return err
			}
			if err := state.PrintGraph(w, data, graph, p.html); err != nil {
				return err
			}
			continue
		}

		// Read & unmarshal the object.
		//
		// Note that this loop must match the general structure of the
		// loop in decode.go. But we don't register type information,
		// etc. and just print the raw structures.
		type objectAndID struct {
			id  uint64
			obj wire.Object
		}
		var (
			tid     uint64 = 1
			objects []objectAndID
			defined map[wire.Uint]bool
		)
		decoder := wire.NewInspectionDecoder(r)
		wp := wirePrinter{printer: p, w: w, graph: graph}
		if p.graphLimit != 0 {
			defined = make(map[wire.Uint]bool)
			decoder.OnReference = func(id wire.Uint) {
				if _, ok := defined[id]; !ok {
					defined[id] = false
				}
			}
		}
		for i := uint64(0); i < hdr.Length; {
			// Unmarshal either a type object or object ID.
			encoded, err := decoder.Load()
			if err != nil {
				return err
			}
			switch we := encoded.(type) {
			case *wire.Type:
				tag := fmt.Sprintf("g%dt%d", graph, tid)
				p.typeSpecs[tag] = we
				if p.html {
					// See below.
					tag = fmt.Sprintf("<a name=\"%s\">%s</a><a href=\"#%s\">&#9875;</a>", tag, tag, tag)
				}
				wp.write(tag + " = ")
				wp.object(encoded)
				wp.write("\n")
				tid++
			case wire.Uint:
				if defined != nil {
					if we == 0 || we > math.MaxUint32 {
						return fmt.Errorf("invalid object ID %d in state graph %d", we, graph+1)
					}
					if defined[we] {
						return fmt.Errorf("duplicate object ID %d in state graph %d", we, graph+1)
					}
					defined[we] = true
				}
				// Unmarshal the actual object.
				obj, err := decoder.Load()
				if err != nil {
					return err
				}
				objects = append(objects, objectAndID{id: uint64(we), obj: obj})
				i++
			default:
				return fmt.Errorf("wanted type or object ID, got %T", encoded)
			}
		}

		if defined != nil && !defined[1] {
			return fmt.Errorf("state graph %d has no root object", graph+1)
		}
		for id, ok := range defined {
			if id > math.MaxUint32 {
				return fmt.Errorf("invalid object reference %d in state graph %d", id, graph+1)
			}
			if !ok {
				return fmt.Errorf("undefined object reference %d in state graph %d", id, graph+1)
			}
		}
		for _, objAndID := range objects {
			// Format the node.
			tag := fmt.Sprintf("g%dr%d", graph, objAndID.id)
			if p.html {
				// Create a little tag with an anchor next to it for linking.
				tag = fmt.Sprintf("<a name=\"%s\">%s</a><a href=\"#%s\">&#9875;</a>", tag, tag, tag)
			}
			wp.write(tag + " = ")
			wp.object(objAndID.obj)
			wp.write("\n")
		}
	}

	return nil
}

// PrintText reads the stream from r and prints text to w.
func PrintText(w io.Writer, r io.Reader) error {
	return (&printer{}).printStream(w, r)
}

// PrintHTML reads the stream from r and prints html to w.
func PrintHTML(w io.Writer, r io.Reader) error {
	return (&printer{html: true}).printStream(w, r)
}

// PrintGraphs prints exactly count object graphs, leaving the rest of r unread.
func PrintGraphs(w io.Writer, r io.Reader, count int, asHTML bool) error {
	if count < 1 {
		return fmt.Errorf("invalid graph count %d", count)
	}
	return (&printer{html: asHTML, graphLimit: count}).printStream(w, r)
}
