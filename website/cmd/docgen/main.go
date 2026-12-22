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

// Binary docgen puts documentation files into a Jekyll source tree.
//
// It reads a JSON manifest: a list of files, each with the path of its
// source and of its destination in the output directory. docgen gives each
// Markdown page Jekyll front matter, with the title from the first "# " line
// of the page, and removes that line. It copies other files without change.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var (
	manifest = flag.String("manifest", "", "path to the JSON manifest")
	out      = flag.String("out", "", "output directory")
)

// file is an entry of the manifest.
type file struct {
	// Src is the path of the source file.
	Src string `json:"src"`

	// Dest is the path of the output file, relative to the output
	// directory.
	Dest string `json:"dest"`

	// Page is true if the file is a Markdown page, and false if docgen
	// copies it.
	Page bool `json:"page"`

	// Header is the front matter of a Markdown page, without the title,
	// the excerpt separator and the "---" lines.
	Header string `json:"header"`
}

// maxLine is the length of the longest line of a page that docgen accepts.
const maxLine = 1 << 20

// scanLines is bufio.ScanLines, but it keeps a "\r" at the end of a line:
// docgen copies lines without change.
func scanLines(data []byte, atEOF bool) (int, []byte, error) {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, data[:i], nil
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

// page writes to w the Jekyll page for the Markdown source r. Jekyll layouts
// show the title, so it moves from the page to the front matter: the title
// is everything after the "#" of the first "# " line. The front matter comes
// first, so page keeps the lines before the title in memory until it finds
// the title; the other lines go to w as page reads them. Each line of the
// page ends with "\n". The caller must flush w.
func page(r io.Reader, w *bufio.Writer, header string) error {
	writeFrontMatter := func(title string) {
		fmt.Fprintf(w, "---\ntitle: \"%s\"\nexcerpt_separator: '<!--/excerpt-->'\n%s\n---\n", title, header)
	}
	writeLine := func(line string) {
		if line == "[TOC]" {
			line = "- TOC\n{:toc}"
		}
		w.WriteString(line)
		w.WriteByte('\n')
	}
	s := bufio.NewScanner(r)
	s.Buffer(nil, maxLine)
	s.Split(scanLines)
	var before []string
	found := false
	for s.Scan() {
		line := s.Text()
		switch {
		case found:
			writeLine(line)
		case strings.HasPrefix(line, "# "):
			found = true
			writeFrontMatter(line[1:])
			for _, l := range before {
				writeLine(l)
			}
			before = nil
		default:
			before = append(before, line)
		}
	}
	if err := s.Err(); err != nil {
		return err
	}
	if !found {
		writeFrontMatter("")
		for _, l := range before {
			writeLine(l)
		}
	}
	return nil
}

// generate writes the output file of f.
func generate(f file) (err error) {
	dest := filepath.Join(*out, f.Dest)
	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		return err
	}
	src, err := os.Open(f.Src)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, src.Close()) }()
	dst, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dst.Close()) }()
	if !f.Page {
		_, err := io.Copy(dst, src)
		return err
	}
	w := bufio.NewWriter(dst)
	if err := page(src, w, f.Header); err != nil {
		return err
	}
	return w.Flush()
}

func run() error {
	// The output directory is a declared output, also with no files.
	if err := os.MkdirAll(*out, 0755); err != nil {
		return err
	}
	b, err := os.ReadFile(*manifest)
	if err != nil {
		return err
	}
	var files []file
	if err := json.Unmarshal(b, &files); err != nil {
		return fmt.Errorf("parsing %s: %w", *manifest, err)
	}
	for _, f := range files {
		if err := generate(f); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	flag.Parse()
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "docgen: %v\n", err)
		os.Exit(1)
	}
}
