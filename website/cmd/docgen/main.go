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
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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

// page returns the Jekyll page for the Markdown source. Jekyll layouts show the
// title, so it moves from the page to the front matter: the title is everything
// after the "#" of the first "# " line. Each line of the page ends with "\n".
func page(source, header string) string {
	lines := strings.Split(source, "\n")
	// Split returns an empty string after a final "\n", and for an empty
	// source. It is not a line.
	if last := len(lines) - 1; lines[last] == "" {
		lines = lines[:last]
	}
	title := ""
	if i := slices.IndexFunc(lines, func(line string) bool {
		return strings.HasPrefix(line, "# ")
	}); i >= 0 {
		title = lines[i][1:]
		lines = slices.Delete(lines, i, i+1)
	}
	var b strings.Builder
	// The front matter is YAML. Each escape sequence that %q writes for valid
	// UTF-8 has the same meaning in a double-quoted YAML string.
	fmt.Fprintf(&b, "---\ntitle: %q\nexcerpt_separator: '<!--/excerpt-->'\n%s\n---\n", title, header)
	for _, line := range lines {
		if line == "[TOC]" {
			line = "- TOC\n{:toc}"
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// generate writes the output file of f.
func generate(f file) error {
	content, err := os.ReadFile(f.Src)
	if err != nil {
		return err
	}
	if f.Page {
		content = []byte(page(string(content), f.Header))
	}
	dest := filepath.Join(*out, f.Dest)
	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		return err
	}
	return os.WriteFile(dest, content, 0644)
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
