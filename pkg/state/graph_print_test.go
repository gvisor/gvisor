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
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"

	"gvisor.dev/gvisor/pkg/state/wire"
)

type printSliceHolder struct {
	full []int
	part []int
}

func (*printSliceHolder) StateTypeName() string { return "state.printSliceHolder" }
func (*printSliceHolder) StateFields() []string { return []string{"full", "part"} }
func (x *printSliceHolder) StateSave(s Sink) {
	s.graph.save(0, &x.full)
	s.graph.save(1, &x.part)
}
func (x *printSliceHolder) StateLoad(_ context.Context, s Source) {
	s.graph.load(0, &x.full)
	s.graph.load(1, &x.part)
}

type printMapHolder struct {
	m map[int]string
}

func (*printMapHolder) StateTypeName() string { return "state.printMapHolder" }
func (*printMapHolder) StateFields() []string { return []string{"m"} }
func (x *printMapHolder) StateSave(s Sink)    { s.graph.save(0, &x.m) }
func (x *printMapHolder) StateLoad(_ context.Context, s Source) {
	s.graph.load(0, &x.m)
}

type printCyclicInlineMap map[int]printCyclicInlineMap

type printCustomInlineMapHolder struct {
	inline map[int]string
	cyclic printCyclicInlineMap
}

func (*printCustomInlineMapHolder) StateTypeName() string { return "state.printCustomInlineMapHolder" }
func (*printCustomInlineMapHolder) StateFields() []string { return []string{"inline"} }
func (x *printCustomInlineMapHolder) StateSave(s Sink) {
	v := x.inline[1]
	s.SaveString(0, &v)
}
func (x *printCustomInlineMapHolder) StateLoad(_ context.Context, s Source) {
	var v string
	s.LoadString(0, &v)
	x.inline = map[int]string{1: v}
	x.cyclic = make(printCyclicInlineMap)
	x.cyclic[7] = x.cyclic
}

var registerPrintTestTypes = sync.OnceFunc(func() {
	Register((*printSliceHolder)(nil))
	Register((*printMapHolder)(nil))
	RegisterStruct((*printCustomInlineMapHolder)(nil))
	fingerprint.Store(0)
})

func encodeRawGraph(t *testing.T, root any) []byte {
	t.Helper()
	registerPrintTestTypes()
	var buf bytes.Buffer
	if _, err := saveGraph(context.Background(), &buf, root); err != nil {
		t.Fatalf("saveGraph: %v", err)
	}
	r := wire.Reader{Reader: bytes.NewReader(buf.Bytes())}
	hdr, err := ReadHeaderMode(&r)
	if err != nil {
		t.Fatalf("ReadHeaderMode: %v", err)
	}
	raw := make([]byte, hdr.Length)
	if _, err := io.ReadFull(r.Reader, raw); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	return raw
}

func TestPrintGraphWriteError(t *testing.T) {
	raw := encodeRawGraph(t, new([128]int))
	for _, asHTML := range []bool{false, true} {
		r, w := io.Pipe()
		go func() {
			// Close during the array, after the object heading.
			io.CopyN(io.Discard, r, 100)
			r.Close()
		}()
		err := PrintGraph(w, raw, 0, asHTML)
		w.Close()
		if err != io.ErrClosedPipe {
			t.Errorf("PrintGraph(html=%v) = %v, want closed pipe", asHTML, err)
		}
	}
}

func TestPrintGraphSliceNotation(t *testing.T) {
	backing := make([]int, 2, 8)
	backing[0], backing[1] = 10, 20
	x := printSliceHolder{
		full: []int{1, 2, 3, 4},
		part: backing,
	}
	raw := encodeRawGraph(t, &x)
	var out strings.Builder
	if err := PrintGraph(&out, raw, 0, false); err != nil {
		t.Fatalf("PrintGraph: %v", err)
	}
	got := out.String()
	for _, want := range []string{"full: g0r1[:4:4]", "part: g0r2[:2:8]"} {
		if !strings.Contains(got, want) {
			t.Errorf("PrintGraph output missing %q:\n%s", want, got)
		}
	}
}

func TestPrintGraphAdjacentChunks(t *testing.T) {
	var types typeTable
	root := types.rootIndex(typeInfoOf(reflect.TypeFor[[][2]string]()))
	elem := types.exactIndex(typeInfoOf(reflect.TypeFor[[2]string]()))
	var data encBuf
	data.uint32(streamMagic)
	data.uint64(schemaFingerprint())
	data.uvarint(uint64(len(types.types)))
	data.bytes(types.buf.b)
	data.uvarint(2)
	data.byte(objKindValue)
	data.uvarint(uint64(root))
	data.byte(objKindArray)
	data.uvarint(uint64(elem))
	data.uvarint(2)
	data.bytes([]byte{1, 2 << 1, 3, 0, 0})
	data.uvarint(2)
	for _, row := range [][2]string{{"one", "two"}, {"three", "four"}} {
		data.bytes([]byte{0, 1})
		data.string(row[0])
		data.string(row[1])
	}
	var out strings.Builder
	if err := PrintGraph(&out, data.b, 0, false); err != nil {
		t.Fatal(err)
	}
	const want = `g0r1 = [["one", "two"], ["three", "four"]]`
	if !strings.Contains(out.String(), want) {
		t.Errorf("missing %q in %s", want, out.String())
	}
}

func TestPrintGraphSparseBackingArray(t *testing.T) {
	const capacity = 1 << 20
	backing := make([]byte, capacity)
	backing[0], backing[capacity-1] = 0xab, 0xcd
	x := [2][]byte{backing[:1], backing[capacity-1:]}
	raw := encodeRawGraph(t, &x)
	for _, asHTML := range []bool{false, true} {
		var out strings.Builder
		if err := PrintGraph(&out, raw, 0, asHTML); err != nil {
			t.Fatal(err)
		}
		if out.Len() > 1024 {
			t.Fatalf("printed %d bytes for two live bytes", out.Len())
		}
		for _, want := range []string{"[:1:1048576]", "g0r1+1048575", "[0:1]: ab", "[1048575:1048576]: cd"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("missing %q in %s", want, out.String())
			}
		}
	}
}

func TestPrintGraphPointerSharedWithEmptySlice(t *testing.T) {
	backing := make([][4096]byte, 1)
	x := [2]any{backing[:0], &backing[0]}
	raw := encodeRawGraph(t, &x)
	var out strings.Builder
	if err := PrintGraph(&out, raw, 0, false); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"g0r1[:0:1]", "interface(*[4096]uint8){g0r1}", "g0r1 = [1]{}"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %s", want, out.String())
		}
	}
}

func TestPrintGraphPointerIntoSpareCapacity(t *testing.T) {
	backing := make([]string, 8)
	backing[0], backing[7] = "first", "last"
	x := [2]any{backing[:1], &backing[7]}
	raw := encodeRawGraph(t, &x)
	var out strings.Builder
	if err := PrintGraph(&out, raw, 0, false); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"g0r1[:1:8]", fmt.Sprintf("g0r1+%d", 7*reflect.TypeFor[string]().Size()), `[0:1]: ["first"]`, `[7:8]: ["last"]`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %s", want, out.String())
		}
	}
}

func TestPrintGraphLargeZeroSizedArray(t *testing.T) {
	const count = 1<<30 + 1
	root := reflect.New(reflect.ArrayOf(count, reflect.TypeFor[struct{}]()))
	raw := encodeRawGraph(t, root.Interface())
	var out strings.Builder
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err := PrintGraph(&out, raw, 0, false)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 256<<10 {
		t.Fatalf("allocated %d bytes for a zero-sized array, want at most 256 KiB", got)
	}
	if got, want := out.String(), "g0r0 = 1073741825 x [struct{}]\n"; got != want {
		t.Errorf("PrintGraph = %q, want %q", got, want)
	}
}

func TestPrintGraphArrayDescriptorBounds(t *testing.T) {
	for _, tc := range []struct {
		count uint64
		want  string
	}{
		{1<<27 + 1, "state data truncated"},
		{math.MaxInt/8 + 1, "invalid array length"},
		{math.MaxInt + 1, "invalid array length"},
	} {
		var data encBuf
		data.uint32(streamMagic)
		data.uint64(schemaFingerprint())
		data.uvarint(2)
		data.bytes([]byte{typeBuiltin, byte(reflect.Uint64), typeArray})
		data.uvarint(tc.count)
		data.bytes([]byte{0, 1, objKindValue, 1, 0})
		if err := PrintGraph(io.Discard, data.b, 0, false); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("PrintGraph for [%d]uint64 error = %v, want %q", tc.count, err, tc.want)
		}
	}
}

func TestPrintGraphLargeSpareCapacity(t *testing.T) {
	const capacity = 1 << 32
	var types typeTable
	root := types.rootIndex(typeInfoOf(reflect.TypeFor[[]byte]()))
	elem := types.exactIndex(typeInfoOf(reflect.TypeFor[byte]()))
	var data encBuf
	data.uint32(streamMagic)
	data.uint64(schemaFingerprint())
	data.uvarint(uint64(len(types.types)))
	data.bytes(types.buf.b)
	data.uvarint(2)
	data.byte(objKindValue)
	data.uvarint(uint64(root))
	data.byte(objKindArray)
	data.uvarint(uint64(elem))
	data.uvarint(capacity)
	data.uvarint(1)
	data.uvarint(2 << 1)
	data.uvarint(2)
	data.uvarint(capacity - 1)
	data.uvarint(0)
	data.bytes([]byte{1, 0, 1, 0xab})

	var out strings.Builder
	if err := PrintGraph(&out, data.b, 0, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "g0r1[:1:4294967296]") || !strings.Contains(out.String(), "[0:1]: ab") {
		t.Errorf("missing slice or live byte in %s", out.String())
	}
	if err := PrintGraph(io.Discard, data.b[:len(data.b)-1], 0, false); err == nil {
		t.Error("accepted a truncated live chunk")
	}
}

func TestPrintGraphTruncatedCompositeArray(t *testing.T) {
	var array [8192]string
	chunk := [][8192]string{array}
	ptr := &array
	var dynamic any = array
	for _, tc := range []struct {
		name string
		root any
	}{
		{"chunk", &chunk},
		{"root", &array},
		{"value", &ptr},
		{"interface", &dynamic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := encodeRawGraph(t, tc.root)
			const want = "truncated array payload: 8192 string elements with 0 bytes remaining"
			if err := PrintGraph(io.Discard, raw[:len(raw)-len(array)], 0, false); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("PrintGraph error = %v, want %q", err, want)
			}
		})
	}
}

func TestPrintGraphNestedArrayAllocations(t *testing.T) {
	const leaves = 1 << 14
	typ := reflect.TypeFor[string]()
	for range 64 {
		typ = reflect.ArrayOf(1, typ)
	}
	root := reflect.New(reflect.ArrayOf(leaves, typ))
	raw := encodeRawGraph(t, root.Interface())
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err := PrintGraph(io.Discard, raw[:len(raw)-1], 0, false)
	runtime.ReadMemStats(&after)
	if got := after.TotalAlloc - before.TotalAlloc; got > 512<<10 {
		t.Fatalf("allocated %d bytes for %d truncated nested strings, want at most 512 KiB", got, leaves)
	}
	if err == nil || !strings.Contains(err.Error(), "truncated array payload: 16384 string elements with 16383 bytes remaining") {
		t.Fatalf("PrintGraph error = %v, want truncated string array", err)
	}

	m := map[string]any{"array": root.Elem().Interface()}
	raw = encodeRawGraph(t, &m)
	runtime.ReadMemStats(&before)
	err = PrintGraph(io.Discard, raw, 0, false)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 2<<20 {
		t.Fatalf("allocated %d bytes rendering %d nested strings, want at most 2 MiB", got, leaves)
	}
}

func TestPrintGraphNestedDimensions(t *testing.T) {
	x := [2]any{[2][2]string{{"a", "b"}, {"c", "d"}}, [2][2]byte{{1, 2}, {3, 4}}}
	var out strings.Builder
	if err := PrintGraph(&out, encodeRawGraph(t, &x), 0, false); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`[["a", "b"], ["c", "d"]]`, `[0102, 0304]`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %s", want, out.String())
		}
	}
}

func TestPrintGraphNestedArrayValues(t *testing.T) {
	key := [2]string{"one", "two"}
	x := [3]any{key, map[[2]string][2]string{key: {"three", "four"}}, [8192][0]string{}}
	var out strings.Builder
	if err := PrintGraph(&out, encodeRawGraph(t, &x), 0, false); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`interface([2]string){["one", "two"]}`, `["one", "two"]: ["three", "four"]`, `8192 x [[]]`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %s", want, out.String())
		}
	}
}

func TestPrintGraphUnhashableMapKey(t *testing.T) {
	for _, tc := range []struct {
		name       string
		key, value any
		wantType   string
	}{
		{"slice", 0, []byte(nil), "[]uint8"},
		{"array-of-slices", 0, [1][]byte{}, "[1][]uint8"},
		{"interface-in-array", [1][1]any{{0}}, []byte(nil), "[]uint8"},
		{"wrapped-array", [1]any{[1]any{0}}, []byte(nil), "[]uint8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := map[any]any{tc.key: tc.value}
			raw := encodeRawGraph(t, &m)
			if err := PrintGraph(io.Discard, raw, 0, false); err != nil {
				t.Fatalf("valid map: %v", err)
			}
			keyType, valueType := len(raw)-4, len(raw)-2
			raw[keyType], raw[valueType] = raw[valueType], raw[keyType]
			want := "unhashable map key type " + tc.wantType
			if err := PrintGraph(io.Discard, raw, 0, false); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("PrintGraph error = %v, want %q", err, want)
			}
		})
	}
}

func TestPrintGraphDeterministic(t *testing.T) {
	x := printMapHolder{m: make(map[int]string)}
	for i := 0; i < 32; i++ {
		x.m[i] = strings.Repeat("x", i%5+1)
	}
	raw := encodeRawGraph(t, &x)

	for _, asHTML := range []bool{false, true} {
		var first strings.Builder
		if err := PrintGraph(&first, raw, 0, asHTML); err != nil {
			t.Fatalf("PrintGraph(html=%v): %v", asHTML, err)
		}
		want := first.String()
		for run := 1; run < 10; run++ {
			var next strings.Builder
			if err := PrintGraph(&next, raw, 0, asHTML); err != nil {
				t.Fatalf("PrintGraph(html=%v) run %d: %v", asHTML, run, err)
			}
			if got := next.String(); got != want {
				t.Fatalf("PrintGraph(html=%v) differed on run %d:\ngot:\n%s\nwant:\n%s", asHTML, run, got, want)
			}
		}
	}
}

func TestPrintGraphUnexportedInlineMapAndTrailingData(t *testing.T) {
	registerPrintTestTypes()
	x := printCustomInlineMapHolder{inline: map[int]string{1: "hello"}}
	raw := encodeRawGraph(t, &x)
	for _, asHTML := range []bool{false, true} {
		var out strings.Builder
		if err := PrintGraph(&out, raw, 0, asHTML); err != nil {
			t.Fatalf("PrintGraph(html=%v) on unexported inline map: %v", asHTML, err)
		}
		if !strings.Contains(out.String(), "hello") {
			t.Errorf("PrintGraph(html=%v) output missing inline map value:\n%s", asHTML, out.String())
		}
		if !strings.Contains(out.String(), "printCyclicInlineMap{...}") {
			t.Errorf("PrintGraph(html=%v) output missing cyclic inline map marker:\n%s", asHTML, out.String())
		}
	}

	withTrailing := append(append([]byte(nil), raw...), 0xff)
	var out strings.Builder
	if err := PrintGraph(&out, withTrailing, 0, false); err == nil || !strings.Contains(err.Error(), "trailing data") {
		t.Fatalf("PrintGraph with trailing byte = %v, want trailing data error", err)
	}
}
