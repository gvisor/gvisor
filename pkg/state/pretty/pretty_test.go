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
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/state/wire"
)

func TestPrintHTMLEscapesUntrustedContent(t *testing.T) {
	var stream bytes.Buffer
	ww := wire.Writer{Writer: &stream}
	if err := state.WriteHeader(&ww, 2, true); err != nil {
		t.Fatalf("WriteHeader: %v", err)
	}

	wire.Save(&ww, &wire.Type{
		Name:   "pkg.<script>alert(1)</script>",
		Fields: []string{"field</pre><img src=x onerror=alert(2)>"},
	})

	s := wire.String("</pre><script>alert(3)</script>&")
	st := wire.Struct{TypeID: 1}
	st.Alloc(1)
	*st.Field(0) = &s
	wire.Save(&ww, wire.Uint(1))
	wire.Save(&ww, &st)

	fn := wire.FieldName("dot<script>alert(4)</script>")
	ref := &wire.Ref{
		Root: 1,
		Type: wire.TypeID(1),
		Dots: []wire.Dot{&fn},
	}
	wire.Save(&ww, wire.Uint(2))
	wire.Save(&ww, ref)

	var htmlOut bytes.Buffer
	if err := PrintHTML(&htmlOut, bytes.NewReader(stream.Bytes())); err != nil {
		t.Fatalf("PrintHTML: %v", err)
	}
	gotHTML := htmlOut.String()
	for _, forbidden := range []string{
		"<script>",
		"</script>",
		"<img",
		"</pre><script>",
	} {
		if strings.Contains(gotHTML, forbidden) {
			t.Errorf("PrintHTML output contains unescaped %q:\n%s", forbidden, gotHTML)
		}
	}
	for _, want := range []string{
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		"&lt;/pre&gt;&lt;img src=x onerror=alert(2)&gt;",
		"&lt;/pre&gt;&lt;script&gt;alert(3)&lt;/script&gt;&amp;",
		"dot&lt;script&gt;alert(4)&lt;/script&gt;",
	} {
		if !strings.Contains(gotHTML, want) {
			t.Errorf("PrintHTML output missing escaped %q:\n%s", want, gotHTML)
		}
	}
	if count := strings.Count(gotHTML, "</pre>"); count != 1 {
		t.Errorf("PrintHTML </pre> count = %d, want 1:\n%s", count, gotHTML)
	}

	var textOut bytes.Buffer
	if err := PrintText(&textOut, bytes.NewReader(stream.Bytes())); err != nil {
		t.Fatalf("PrintText: %v", err)
	}
	if !strings.Contains(textOut.String(), "</pre><script>alert(3)</script>&") {
		t.Errorf("PrintText unexpectedly HTML-escaped text output:\n%s", textOut.String())
	}
}

type errReader struct {
	err error
}

func (e errReader) Read([]byte) (int, error) {
	return 0, e.err
}

func TestPrintStreamNonObjectPropagatesReadError(t *testing.T) {
	var stream bytes.Buffer
	ww := wire.Writer{Writer: &stream}
	if err := state.WriteHeader(&ww, 64, false); err != nil {
		t.Fatalf("WriteHeader: %v", err)
	}
	wantErr := errors.New("corrupt stream")

	var out bytes.Buffer
	if err := PrintText(&out, io.MultiReader(bytes.NewReader(stream.Bytes()), errReader{err: wantErr})); !errors.Is(err, wantErr) {
		t.Errorf("PrintText err = %v, want %v", err, wantErr)
	}
	out.Reset()
	if err := PrintHTML(&out, io.MultiReader(bytes.NewReader(stream.Bytes()), errReader{err: wantErr})); !errors.Is(err, wantErr) {
		t.Errorf("PrintHTML err = %v, want %v", err, wantErr)
	}
}

type readSizeRecorder struct {
	io.Reader
	largest int
}

func (r *readSizeRecorder) Read(p []byte) (int, error) {
	r.largest = max(r.largest, len(p))
	return r.Reader.Read(p)
}

func TestPrintGraphsReadsTruncatedPayloadIncrementally(t *testing.T) {
	const size = 1 << 20
	for _, format := range []string{"graph", "wire-string"} {
		t.Run(format, func(t *testing.T) {
			var stream bytes.Buffer
			w := wire.Writer{Writer: &stream}
			if format == "graph" {
				const graphFlag = 1 << 62
				if err := state.WriteHeader(&w, graphFlag|size, true); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := state.WriteHeader(&w, 1, true); err != nil {
					t.Fatal(err)
				}
				wire.Save(&w, wire.Uint(1))
				wire.Save(&w, new(wire.String))
				stream.Truncate(stream.Len() - 1)
				wire.SaveUint(&w, size)
			}
			stream.WriteByte('x')
			r := readSizeRecorder{Reader: &stream}
			if err := PrintGraphs(io.Discard, &r, 1, false); err == nil {
				t.Fatal("accepted a one-byte payload")
			}
			if r.largest > 64<<10 {
				t.Errorf("requested a %d-byte buffer for a truncated payload", r.largest)
			}
		})
	}
}

func TestPrintGraphsDeepWireArray(t *testing.T) {
	const depth = 257
	typ := reflect.TypeFor[uint8]()
	for range depth {
		typ = reflect.ArrayOf(1, typ)
	}
	root := reflect.New(typ)
	leaf := root.Elem()
	for range depth {
		leaf = leaf.Index(0)
	}
	leaf.SetUint(42)
	defer state.EnableGraphEngine(state.GraphEngineEnabled())
	state.EnableGraphEngine(false)
	var stream bytes.Buffer
	if _, err := state.Save(t.Context(), &stream, root.Interface()); err != nil {
		t.Fatal(err)
	}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err := PrintGraphs(io.Discard, bytes.NewReader(stream.Bytes()), 1, false)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("inspecting %d explicit array levels: %v", depth, err)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 256<<10 {
		t.Fatalf("allocated %d bytes inspecting %d array levels, want at most 256 KiB", got, depth)
	}
	var out, want strings.Builder
	if err := PrintGraphs(&out, &stream, 1, false); err != nil {
		t.Fatal(err)
	}
	tabs := strings.Repeat("\t", depth)
	want.WriteString("g0r1 = ")
	for i := range depth {
		want.WriteString("[\n")
		want.WriteString(tabs[:i+1])
	}
	want.WriteString("42")
	for i := depth - 1; i >= 0; i-- {
		want.WriteString(",\n")
		want.WriteString(tabs[:i])
		want.WriteString("]")
	}
	want.WriteString("\n")
	if out.String() != want.String() {
		t.Errorf("expected 42 nested in %d single-element arrays, got %q", depth, out.String())
	}
}

func TestPrintGraphsDeepWireType(t *testing.T) {
	const depth = 512
	var key wire.TypeSpec = wire.TypeID(1)
	for range depth {
		key = &wire.TypeSpecPointer{Type: key}
	}
	var stream bytes.Buffer
	w := wire.Writer{Writer: &stream}
	if err := state.WriteHeader(&w, 1, true); err != nil {
		t.Fatal(err)
	}
	wire.Save(&w, &wire.Type{Name: "uint8"})
	wire.Save(&w, wire.Uint(1))
	wire.Save(&w, &wire.Interface{
		Type:  &wire.TypeSpecMap{Key: key, Value: &wire.TypeSpecSlice{Type: wire.TypeID(1)}},
		Value: &wire.Ref{},
	})
	var out strings.Builder
	if err := PrintGraphs(&out, &stream, 1, false); err != nil {
		t.Fatal(err)
	}
	want := "(map[" + strings.Repeat("(*", depth) + "g0t1=uint8" + strings.Repeat(")", depth) + "]([]g0t1=uint8))"
	if !strings.Contains(out.String(), want) {
		t.Errorf("missing map type %q in %q", want, out.String())
	}
}

func TestPrintGraphsNestedWireZeros(t *testing.T) {
	empty, text := wire.String(""), wire.String("x")
	var stream bytes.Buffer
	w := wire.Writer{Writer: &stream}
	if err := state.WriteHeader(&w, 1, true); err != nil {
		t.Fatal(err)
	}
	wire.Save(&w, wire.Uint(1))
	wire.Save(&w, &wire.Array{Contents: []wire.Object{
		&wire.Array{Contents: []wire.Object{&empty, &text}},
		&wire.Array{Contents: []wire.Object{&empty, &empty}},
	}})
	var out strings.Builder
	if err := PrintGraphs(&out, &stream, 1, false); err != nil {
		t.Fatal(err)
	}
	const want = "g0r1 = [\n\t[\n\t\t\"\",\n\t\t\"x\",\n\t],\n\t... (1 zeros),\n]\n"
	if out.String() != want {
		t.Errorf("PrintGraphs = %q, want %q", out.String(), want)
	}
}

func TestPrintGraphsImplicitArrayAllocations(t *testing.T) {
	var stream bytes.Buffer
	w := wire.Writer{Writer: &stream}
	if err := state.WriteHeader(&w, 2, true); err != nil {
		t.Fatal(err)
	}
	wire.Save(&w, wire.Uint(1))
	wire.Save(&w, &wire.Array{})
	stream.Truncate(stream.Len() - 1)
	wire.SaveUint(&w, 1<<16)
	wire.Save(&w, wire.Nil{})
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err := PrintGraphs(io.Discard, &stream, 1, false)
	runtime.ReadMemStats(&after)
	if got := after.TotalAlloc - before.TotalAlloc; got > 128<<10 {
		t.Fatalf("allocated %d bytes for an implicit array, want at most 128 KiB", got)
	}
	if err == nil || err.Error() != "invalid zero-payload wire element tag 5" {
		t.Errorf("PrintGraphs error = %v, want invalid nil element tag", err)
	}
}

func TestPrintGraphsRejectsExcessiveImplicitValues(t *testing.T) {
	for _, tc := range []struct {
		name string
		obj  wire.Object
		tags int
	}{
		{"array", &wire.Array{}, 1},
		{"map", &wire.Map{}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stream bytes.Buffer
			w := wire.Writer{Writer: &stream}
			if err := state.WriteHeader(&w, 1, true); err != nil {
				t.Fatal(err)
			}
			wire.Save(&w, wire.Uint(1))
			wire.Save(&w, tc.obj)
			stream.Truncate(stream.Len() - 1)
			wire.SaveUint(&w, 1<<16+1)
			for range tc.tags {
				wire.Save(&w, wire.Nil{})
			}
			if err := PrintGraphs(io.Discard, &stream, 1, false); err == nil {
				t.Fatal("accepted an oversized collection without element payloads")
			}
		})
	}
}

func TestPrintGraphsRejectsMalformedWireVarints(t *testing.T) {
	for _, position := range []string{"object-id", "payload"} {
		t.Run(position, func(t *testing.T) {
			for _, last := range []byte{2, 0x80} {
				var stream bytes.Buffer
				w := wire.Writer{Writer: &stream}
				if err := state.WriteHeader(&w, 1, true); err != nil {
					t.Fatal(err)
				}
				if position == "payload" {
					wire.Save(&w, wire.Uint(1))
				}
				wire.Save(&w, wire.Uint(0))
				stream.Truncate(stream.Len() - 1)
				stream.Write(bytes.Repeat([]byte{0x80}, 9))
				stream.WriteByte(last)
				if err := PrintGraphs(io.Discard, &stream, 1, false); err == nil {
					t.Errorf("accepted a varint with tenth byte %#x", last)
				}
			}
		})
	}
}

func TestPrintGraphsObjectIDs(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ids     []wire.Uint
		wantErr bool
	}{
		{"zero", []wire.Uint{1, 0}, true},
		{"overflow", []wire.Uint{1, math.MaxUint32 + 1}, true},
		{"duplicate-root", []wire.Uint{1, 1}, true},
		{"duplicate-object", []wire.Uint{1, 2, 3, 2}, true},
		{"missing-root", []wire.Uint{2, 3}, true},
		{"gap", []wire.Uint{1, 2, 4}, false},
		{"largest", []wire.Uint{1, math.MaxUint32}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stream bytes.Buffer
			w := wire.Writer{Writer: &stream}
			if err := state.WriteHeader(&w, uint64(len(tc.ids)), true); err != nil {
				t.Fatal(err)
			}
			target := tc.ids[len(tc.ids)-1]
			for _, id := range tc.ids {
				wire.Save(&w, id)
				if id == 1 && !tc.wantErr {
					wire.Save(&w, &wire.Ref{Root: target})
				} else {
					wire.Save(&w, wire.Uint(42))
				}
			}
			var out strings.Builder
			if err := PrintGraphs(&out, &stream, 1, true); (err != nil) != tc.wantErr {
				t.Fatalf("object IDs %v: error = %v, want error = %t", tc.ids, err, tc.wantErr)
			}
			if want := fmt.Sprintf(`href="#g0r%d"`, target); !tc.wantErr && !strings.Contains(out.String(), want) {
				t.Errorf("missing link %q in %s", want, out.String())
			}
		})
	}
}

func TestPrintGraphsRejectsInvalidReferences(t *testing.T) {
	for _, tc := range []struct {
		name string
		obj  wire.Object
		want string
	}{
		{"missing", &wire.Ref{Root: 2}, "undefined object reference 2 in state graph 1"},
		{"overflow", &wire.Ref{Root: math.MaxUint32 + 1}, "invalid object reference 4294967296 in state graph 1"},
		{"nested", &wire.Array{Contents: []wire.Object{&wire.Ref{Root: 3}}}, "undefined object reference 3 in state graph 1"},
		{"slice", &wire.Slice{Capacity: 1, Ref: wire.Ref{Root: 4}}, "undefined object reference 4 in state graph 1"},
		{"nil-empty-backing", &wire.Slice{Capacity: 1}, "nil backing reference for slice with capacity 1"},
		{"nil-full-backing", &wire.Slice{Length: 1, Capacity: 1}, "nil backing reference for slice with capacity 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stream bytes.Buffer
			w := wire.Writer{Writer: &stream}
			if err := state.WriteHeader(&w, 1, true); err != nil {
				t.Fatal(err)
			}
			wire.Save(&w, wire.Uint(1))
			wire.Save(&w, tc.obj)
			if err := PrintGraphs(io.Discard, &stream, 1, false); err == nil || err.Error() != tc.want {
				t.Errorf("PrintGraphs error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestPrintGraphsNilWireSlice(t *testing.T) {
	var stream bytes.Buffer
	w := wire.Writer{Writer: &stream}
	if err := state.WriteHeader(&w, 1, true); err != nil {
		t.Fatal(err)
	}
	wire.Save(&w, wire.Uint(1))
	wire.Save(&w, &wire.Slice{})
	var out strings.Builder
	if err := PrintGraphs(&out, &stream, 1, false); err != nil {
		t.Fatal(err)
	}
	if got, want := out.String(), "g0r1 = g0r0{len:0,cap:0}\n"; got != want {
		t.Errorf("PrintGraphs = %q, want %q", got, want)
	}
}

func TestPrintGraphsWireSliceBounds(t *testing.T) {
	for _, tc := range []struct {
		name             string
		length, capacity wire.Uint
		wantErr          bool
	}{
		{"empty", 0, 1, false},
		{"full", 1, 1, false},
		{"too-long", 2, 1, true},
		{"capacity-overflow", 0, math.MaxInt + 1, true},
		{"length-overflow", math.MaxInt + 1, math.MaxInt + 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stream bytes.Buffer
			w := wire.Writer{Writer: &stream}
			if err := state.WriteHeader(&w, 2, true); err != nil {
				t.Fatal(err)
			}
			wire.Save(&w, wire.Uint(1))
			wire.Save(&w, &wire.Slice{Length: tc.length, Capacity: tc.capacity, Ref: wire.Ref{Root: 2}})
			wire.Save(&w, wire.Uint(2))
			wire.Save(&w, &wire.Array{Contents: []wire.Object{wire.Uint(42)}})
			var out strings.Builder
			err := PrintGraphs(&out, &stream, 1, false)
			if tc.wantErr {
				want := fmt.Sprintf("invalid slice length %d for capacity %d", tc.length, tc.capacity)
				if err == nil || err.Error() != want {
					t.Errorf("PrintGraphs error = %v, want %q", err, want)
				}
				return
			}
			want := fmt.Sprintf("g0r1 = g0r2{len:%d,cap:1}", tc.length)
			if err != nil || !strings.Contains(out.String(), want) {
				t.Errorf("PrintGraphs = %q, %v, want %q", out.String(), err, want)
			}
		})
	}
}

func TestPrintGraphsLeavesRemainderUnread(t *testing.T) {
	var stream bytes.Buffer
	ww := wire.Writer{Writer: &stream}
	for _, value := range []wire.String{"cpu-feature-state", "kernel-state"} {
		if err := state.WriteHeader(&ww, 1, true); err != nil {
			t.Fatalf("WriteHeader: %v", err)
		}
		wire.Save(&ww, &wire.Type{Name: "state", Fields: []string{"value"}})
		root := wire.Struct{TypeID: 1}
		root.Alloc(1)
		*root.Field(0) = &value
		wire.Save(&ww, wire.Uint(1))
		wire.Save(&ww, &root)
	}
	const remainder = "opaque trailing data"
	stream.WriteString(remainder)
	for _, tc := range []struct {
		name string
		html bool
	}{
		{name: "text"},
		{name: "html", html: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			r := bytes.NewReader(stream.Bytes())
			if err := PrintGraphs(&out, r, 2, tc.html); err != nil {
				t.Fatalf("PrintGraphs: %v", err)
			}
			got := out.String()
			cpu := strings.Index(got, "cpu-feature-state")
			kernel := strings.Index(got, "kernel-state")
			if cpu < 0 || kernel <= cpu || strings.Contains(got, remainder) {
				t.Errorf("want two graphs without trailing data, got:\n%s", got)
			}
			for _, id := range []string{"g0r1", "g0t1", "g1r1", "g1t1"} {
				definition := id + " = "
				if tc.html {
					definition = `<a name="` + id + `">`
				}
				if n := strings.Count(got, definition); n != 1 {
					t.Errorf("found %d definitions of %s, want one:\n%s", n, id, got)
				}
			}
			if left, err := io.ReadAll(r); err != nil || string(left) != remainder {
				t.Errorf("remaining stream = %q, err = %v; want %q", left, err, remainder)
			}
		})
	}
}
