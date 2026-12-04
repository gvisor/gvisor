// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package headers

import (
	"flag"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/bazelbuild/rules_go/go/runfiles"
	"github.com/google/go-cmp/cmp"
)

var manifest = flag.String("manifest", "", "runfiles path of the tracked source manifest")

const (
	apache = `Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.`

	bsd = `Use of this source code is governed by a BSD-style
license that can be found in the LICENSE file or at
https://developers.google.com/open-source/licenses/bsd.`

	mit = `Copyright © 1994-1999 Lucent Technologies Inc. All rights reserved.
Revisions Copyright © 2000-2007 Vita Nuova Holdings Limited (www.vitanuova.com).  All rights reserved.
Portions Copyright 2009 The Go Authors. All rights reserved.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.  IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.`

	// holder matches the years and holders of copyright lines. Files copied from
	// other projects keep the lines of those projects, some of which have no year.
	holder = `(?:\d{4} The gVisor Authors\.|(?:\d{4} )?The (?:containerd|runc) Authors\.|\d{4} The Go Authors\. All rights reserved\.)`
)

var (
	copyright   = regexp.MustCompile(`^(?://|#|/\*) Copyright ` + holder + `(?:\n(?://|#| \*) Copyright ` + holder + `)*\n`)
	apacheSlash = commentNotice("//", "\n"+apache)
	apacheHash  = commentNotice("#", "\n"+apache)
	apacheBlock = commentNotice(" *", "\n"+apache) + " */\n"
	bsdSlash    = commentNotice("//", "\n"+bsd)
	mitSlash    = commentNotice("//", mit)
	bsdPrefixes = []string{
		"pkg/hostarch/",
		"pkg/safecopy/",
		"pkg/sentry/time/",
		"pkg/sync/",
	}
)

func commentNotice(prefix, text string) string {
	var notice strings.Builder
	for line := range strings.SplitSeq(text, "\n") {
		notice.WriteString(prefix)
		if line != "" {
			notice.WriteByte(' ')
			notice.WriteString(line)
		}
		notice.WriteByte('\n')
	}
	return notice.String()
}

func TestLicenseHeaders(t *testing.T) {
	runfile, err := runfiles.Rlocation(*manifest)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(runfile)
	if err != nil {
		t.Fatal(err)
	}
	names, ok := strings.CutSuffix(string(data), "\x00")
	if !ok || names == "" {
		t.Fatal("expected a nonempty, NUL-terminated source manifest")
	}
	for i, name := range strings.Split(names, "\x00") {
		t.Run(name, func(t *testing.T) {
			source, err := runfiles.Rlocation(path.Join(path.Dir(*manifest), "sources", strconv.Itoa(i)))
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(source)
			if err != nil {
				t.Fatal(err)
			}
			checkHeader(t, name, string(data))
		})
	}
}

func TestCopyrightLine(t *testing.T) {
	for _, tc := range []struct {
		line string
		want bool
	}{
		{line: "// Copyright 2026 The gVisor Authors.", want: true},
		{line: "// Copyright The gVisor Authors."},
		{line: "// Copyright 2026 The gVisor Authors"},
		{line: "// Copyright 2026 The gVisor Authors. TODO"},
		{line: "// Copyright 2026 The TODO Authors."},
		{line: "// Copyright TODO"},
	} {
		t.Run(tc.line, func(t *testing.T) {
			if got := copyright.MatchString(tc.line + "\n"); got != tc.want {
				t.Errorf("copyright.MatchString(%q) = %t, want %t", tc.line, got, tc.want)
			}
		})
	}
}

func checkHeader(t *testing.T, name, source string) {
	t.Helper()
	if name == "pkg/safecopy/memcpy_amd64.s" {
		checkNotice(t, mitSlash, source)
		return
	}
	if strings.HasPrefix(source, "#!") {
		_, source, _ = strings.Cut(source, "\n")
		source = strings.TrimPrefix(source, "\n")
	}
	match := copyright.FindStringIndex(source)
	if match == nil {
		firstLine, _, _ := strings.Cut(source, "\n")
		t.Fatalf("missing or malformed copyright line; first line is %q", firstLine)
	}
	notice := source[match[1]:]
	want := apacheSlash
	switch {
	case strings.HasPrefix(source, "#"):
		want = apacheHash
	case strings.HasPrefix(source, "/*"):
		want = apacheBlock
	case strings.HasPrefix(notice, "//\n// Use of this source code") &&
		slices.ContainsFunc(bsdPrefixes, func(prefix string) bool {
			return strings.HasPrefix(name, prefix)
		}):
		want = bsdSlash
	}
	checkNotice(t, want, notice)
}

func checkNotice(t *testing.T, want, source string) {
	t.Helper()
	if strings.HasPrefix(source, want) {
		return
	}
	// Limit the diff to the space the notice should occupy.
	lines := strings.Split(want, "\n")
	got := strings.SplitN(source, "\n", len(lines))
	if len(got) == len(lines) {
		got[len(got)-1] = ""
	}
	t.Errorf("license notice (-want +got):\n%s", cmp.Diff(lines, got))
}
