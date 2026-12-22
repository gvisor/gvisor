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

package main

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPage(t *testing.T) {
	const header = "layout: docs"
	frontMatter := func(title string) string {
		return "---\ntitle: \"" + title + "\"\nexcerpt_separator: '<!--/excerpt-->'\n" + header + "\n---\n"
	}
	for _, tc := range []struct {
		name string
		src  string
		want string
	}{
		{
			name: "empty file",
			src:  "",
			want: frontMatter(""),
		},
		{
			name: "only a newline",
			src:  "\n",
			want: frontMatter("") + "\n",
		},
		{
			name: "no trailing newline",
			src:  "# Title\ntext",
			want: frontMatter(" Title") + "text\n",
		},
		{
			name: "no title line",
			src:  "text\nmore\n",
			want: frontMatter("") + "text\nmore\n",
		},
		{
			name: "only the first title line is removed",
			src:  "# One\ntext\n# Two\n",
			want: frontMatter(" One") + "text\n# Two\n",
		},
		{
			name: "a second-level heading is not a title",
			src:  "## Section\n# Title\n",
			want: frontMatter(" Title") + "## Section\n",
		},
		{
			name: "a hash without a space is not a title",
			src:  "#Title\n",
			want: frontMatter("") + "#Title\n",
		},
		{
			name: "the title keeps its leading spaces",
			src:  "#   Title\n",
			want: frontMatter("   Title"),
		},
		{
			name: "only a [TOC] line becomes the toc tag",
			src:  "[TOC]\n [TOC]\n[TOC] \n",
			want: frontMatter("") + "- TOC\n{:toc}\n [TOC]\n[TOC] \n",
		},
		{
			name: "long lines are kept",
			src:  "# " + strings.Repeat("t", 100000) + "\n" + strings.Repeat("x", 100000) + "\n",
			want: frontMatter(" "+strings.Repeat("t", 100000)) + strings.Repeat("x", 100000) + "\n",
		},
		{
			name: "CRLF line endings are kept",
			src:  "# Title\r\n[TOC]\r\ntext\r\n",
			want: frontMatter(" Title\r") + "[TOC]\r\ntext\r\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got strings.Builder
			w := bufio.NewWriter(&got)
			if err := page(strings.NewReader(tc.src), w, header); err != nil {
				t.Fatalf("page(%q) failed: %v", tc.src, err)
			}
			if err := w.Flush(); err != nil {
				t.Fatalf("Flush failed: %v", err)
			}
			if got.String() != tc.want {
				t.Errorf("page(%q) = %q, want %q", tc.src, got.String(), tc.want)
			}
		})
	}
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	page := write("page.md", "intro\n# Title\n[TOC]\n")
	image := write("image.png", "\x89PNG\r\n")
	*manifest = write("manifest.json", `[
		{"src": "`+page+`", "dest": "docs/page.md", "page": true, "header": "layout: docs"},
		{"src": "`+image+`", "dest": "docs/a/image.png"}
	]`)
	*out = filepath.Join(dir, "out")
	if err := run(); err != nil {
		t.Fatalf("run failed: %v", err)
	}
	for _, tc := range []struct {
		dest string
		want string
	}{
		{
			dest: "docs/page.md",
			want: "---\ntitle: \" Title\"\nexcerpt_separator: '<!--/excerpt-->'\nlayout: docs\n---\nintro\n- TOC\n{:toc}\n",
		},
		{
			dest: "docs/a/image.png",
			want: "\x89PNG\r\n",
		},
	} {
		got, err := os.ReadFile(filepath.Join(*out, tc.dest))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != tc.want {
			t.Errorf("%s = %q, want %q", tc.dest, got, tc.want)
		}
	}
}

func TestRunEmpty(t *testing.T) {
	dir := t.TempDir()
	*manifest = filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(*manifest, []byte("[]"), 0644); err != nil {
		t.Fatal(err)
	}
	*out = filepath.Join(dir, "out")
	if err := run(); err != nil {
		t.Fatalf("run failed: %v", err)
	}
	if fi, err := os.Stat(*out); err != nil || !fi.IsDir() {
		t.Errorf("Stat(%s) = %v, %v, want a directory", *out, fi, err)
	}
}
