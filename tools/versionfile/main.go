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

// Binary versionfile writes a file that contains the gVisor version.
//
// It reads STABLE_VERSION from the stable workspace status file of Bazel.
// The version is the part of its value from the first digit: the value
// "release-20260101.0" gives the version "20260101.0". versionfile writes
// the format with each "{VERSION}" replaced by the version.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"unicode"
)

var (
	status = flag.String("status", "", "path to the stable workspace status file")
	format = flag.String("format", "", "contents of the output file, with {VERSION} for the version")
	out    = flag.String("out", "", "path to the output file")
)

// errNoVersion is the error of version when the file has no STABLE_VERSION.
var errNoVersion = errors.New("no STABLE_VERSION")

// version returns the version in the workspace status file at path.
func version(path string) (v string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	s := bufio.NewScanner(f)
	for s.Scan() {
		key, value, _ := strings.Cut(s.Text(), " ")
		if key != "STABLE_VERSION" {
			continue
		}
		if i := strings.IndexFunc(value, unicode.IsDigit); i >= 0 {
			return value[i:], nil
		}
		return "", nil
	}
	if err := s.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("%s: %w", path, errNoVersion)
}

func run() error {
	v, err := version(*status)
	if err != nil {
		return err
	}
	return os.WriteFile(*out, []byte(strings.ReplaceAll(*format, "{VERSION}", v)), 0644)
}

func main() {
	flag.Parse()
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "versionfile: %v\n", err)
		os.Exit(1)
	}
}
