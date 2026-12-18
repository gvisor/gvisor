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
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
)

func checkArchive(manifest []byte, archive io.Reader) error {
	compressed, err := gzip.NewReader(archive)
	if err != nil {
		return err
	}
	defer compressed.Close()

	members := make(map[string]struct{})
	reader := tar.NewReader(compressed)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if header.Typeflag != tar.TypeDir {
			members[strings.TrimPrefix(header.Name, "./")] = struct{}{}
		}
	}
	// Read through the gzip trailer to verify the checksum.
	if _, err := io.Copy(io.Discard, compressed); err != nil {
		return err
	}

	var missing []string
	for name := range strings.SplitSeq(strings.TrimSuffix(string(manifest), "\n"), "\n") {
		if _, ok := members[name]; !ok {
			missing = append(missing, name)
		}
	}
	if len(missing) != 0 {
		return fmt.Errorf("missing release members:\n%s", strings.Join(missing, "\n"))
	}
	return nil
}

func main() {
	log.SetFlags(0)
	if len(os.Args) != 2 {
		log.Fatal("usage: check-staged-binaries MANIFEST < ARCHIVE.tar.gz")
	}
	manifest, err := os.ReadFile(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	if err := checkArchive(manifest, os.Stdin); err != nil {
		log.Fatalf("check staged archive: %v", err)
	}
}
