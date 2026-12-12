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
	"io"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/state/statefile"
)

func TestRestoreGuestPageSize(t *testing.T) {
	before := previousMetadata
	t.Cleanup(func() { previousMetadata = before })
	for _, tc := range []struct {
		name  string
		saved string
		allow bool
	}{
		{"4KiB", "4096", hostarch.PageSize == 4096},
		{"16KiB", "16384", hostarch.PageSize == 16384},
		{"64KiB", "65536", hostarch.PageSize == 65536},
		{"untagged", "", false},
		{"malformed", "invalid", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metadata := statefile.CompressionLevelNone.ToMetadata()
			metadata["guest_mmap_layout"] = "0x1000000000/0x1000000000"
			if tc.saved != "" {
				metadata["guest_page_size"] = tc.saved
			}
			var checkpoint bytes.Buffer
			w, err := statefile.NewWriter(&checkpoint, nil, metadata)
			if err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			previousMetadata = nil
			r, _, err := NewStatefileReader(io.NopCloser(&checkpoint), nil, 1<<36)
			if r != nil {
				defer r.Close()
			}
			if tc.allow {
				if err != nil {
					t.Fatalf("opening compatible checkpoint: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "page size") {
				t.Errorf("opening incompatible checkpoint: got %v, want page size error", err)
			}
			if previousMetadata != nil {
				t.Error("incompatible checkpoint replaced the sandbox metadata")
			}
		})
	}
}
