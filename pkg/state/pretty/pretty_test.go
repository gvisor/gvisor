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
	"encoding/binary"
	"io"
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

// TestPrintStreamStopsAtNonObjectData checks that printing stops at data that
// is not an object, as in a state file where MemoryFile state follows the
// objects. That state starts with a little-endian length and not with a
// header, so no header that follows it is reliable.
func TestPrintStreamStopsAtNonObjectData(t *testing.T) {
	var stream bytes.Buffer
	ww := wire.Writer{Writer: &stream}
	if err := state.WriteHeader(&ww, 1, true); err != nil {
		t.Fatalf("WriteHeader: %v", err)
	}
	s := wire.String("before non-object data")
	wire.Save(&ww, wire.Uint(1))
	wire.Save(&ww, &s)
	objectsLen := stream.Len()
	// Read as headers, these bytes give a non-object header, and then bytes
	// that are not valid headers.
	var length [8]byte
	binary.LittleEndian.PutUint64(length[:], 6)
	stream.Write(length[:])
	stream.Write(bytes.Repeat([]byte{0xff}, 10))

	for _, tc := range []struct {
		name  string
		print func(io.Writer, io.Reader) error
	}{
		{name: "text", print: PrintText},
		{name: "html", print: PrintHTML},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			br := bytes.NewReader(stream.Bytes())
			if err := tc.print(&out, br); err != nil {
				t.Fatalf("print: %v", err)
			}
			// The non-object header is 1 byte.
			if got, want := stream.Len()-br.Len(), objectsLen+1; got != want {
				t.Errorf("print read %d bytes, want %d", got, want)
			}
			for _, want := range []string{"before non-object data", "(non-object data follows)"} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("output missing %q:\n%s", want, out.String())
				}
			}
		})
	}
}

// TestPrintStreamNumbersGraphs checks that each object graph gets its own
// number, so that type and object tags do not collide.
func TestPrintStreamNumbersGraphs(t *testing.T) {
	var stream bytes.Buffer
	ww := wire.Writer{Writer: &stream}
	for _, v := range []string{"first", "second"} {
		if err := state.WriteHeader(&ww, 1, true); err != nil {
			t.Fatalf("WriteHeader: %v", err)
		}
		wire.Save(&ww, &wire.Type{Name: "pkg." + v})
		s := wire.String(v)
		wire.Save(&ww, wire.Uint(1))
		wire.Save(&ww, &s)
	}

	var out bytes.Buffer
	if err := PrintText(&out, bytes.NewReader(stream.Bytes())); err != nil {
		t.Fatalf("PrintText: %v", err)
	}
	for _, want := range []string{
		"g0t1 = type pkg.first",
		`g0r1 = "first"`,
		"g1t1 = type pkg.second",
		`g1r1 = "second"`,
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q:\n%s", want, out.String())
		}
	}
}
