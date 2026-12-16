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
	"bytes"
	"compress/gzip"
	"errors"
	"testing"
)

// gzipTrailerSize is the size of the checksum and the length that end a gzip
// stream.
const gzipTrailerSize = 8

// makeArchive returns a gzip-compressed tar archive of empty members.
func makeArchive(t *testing.T, headers ...tar.Header) []byte {
	t.Helper()
	var archive bytes.Buffer
	compressed := gzip.NewWriter(&archive)
	writer := tar.NewWriter(compressed)
	for _, header := range headers {
		if err := writer.WriteHeader(&header); err != nil {
			t.Fatalf("WriteHeader(%+v): %v", header, err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("closing the tar writer: %v", err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatalf("closing the gzip writer: %v", err)
	}
	return archive.Bytes()
}

func TestCheckArchive(t *testing.T) {
	manifest := []byte("gvisor-bin/gvisor_sentry\nrunsc\n")
	sentry := tar.Header{Name: "gvisor-bin/gvisor_sentry", Typeflag: tar.TypeReg}
	runsc := tar.Header{Name: "runsc", Typeflag: tar.TypeReg}
	complete := makeArchive(t, sentry, runsc)
	badChecksum := bytes.Clone(complete)
	badChecksum[len(badChecksum)-gzipTrailerSize] ^= 0xff

	for _, tc := range []struct {
		name    string
		archive []byte
		wantErr error
	}{
		{name: "complete", archive: complete},
		{name: "dot prefix", archive: makeArchive(t,
			tar.Header{Name: "./gvisor-bin/gvisor_sentry", Typeflag: tar.TypeReg},
			tar.Header{Name: "./runsc", Typeflag: tar.TypeReg},
		)},
		{name: "missing member", archive: makeArchive(t, runsc), wantErr: errMissingMembers},
		{name: "member is a directory", archive: makeArchive(t,
			sentry,
			tar.Header{Name: "runsc", Typeflag: tar.TypeDir},
		), wantErr: errMissingMembers},
		{name: "bad checksum", archive: badChecksum, wantErr: gzip.ErrChecksum},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkArchive(manifest, bytes.NewReader(tc.archive)); !errors.Is(err, tc.wantErr) {
				t.Errorf("checkArchive() = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
