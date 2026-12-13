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

package hostos

import (
	"bytes"
	"fmt"
	"math"
	"strings"
	"testing"
)

func TestTotalSystemMemory(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
		want    uint64
		swap    uint64
		err     string
	}{
		{
			name:    "simple",
			content: "MemTotal: 123\n",
			want:    123,
		},
		{
			name:    "kb",
			content: "MemTotal: 123 kB\n",
			want:    123 * 1024,
		},
		{
			name:    "multi-line",
			content: "Something: 123\nMemTotal: 456\nAnotherThing: 789\n",
			want:    456,
		},
		{
			name:    "ram-and-swap",
			content: "MemTotal: 456 kB\nMemFree: 12 kB\nSwapTotal: 789 kB\n",
			want:    456 * 1024,
			swap:    789 * 1024,
		},
		{
			name:    "sum-overflow",
			content: fmt.Sprintf("SwapTotal: 1\nMemTotal: %d\n", uint64(math.MaxUint64)),
			err:     "too large",
		},
		{
			name:    "not-found",
			content: "Something: 123 kB\nAnotherThing: 789 kB\n",
			err:     "not found",
		},
		{
			name:    "no-number",
			content: "MemTotal: \n",
			err:     "malformed",
		},
		{
			name:    "only-unit",
			content: "MemTotal: kB\n",
			err:     "invalid syntax",
		},
		{
			name:    "negative",
			content: "MemTotal: -1\n",
			err:     "invalid syntax",
		},
		{
			name:    "overflow",
			content: fmt.Sprintf("MemTotal: %d kB\n", uint64(math.MaxUint64)),
			err:     "too large",
		},
		{
			name:    "unkown-unit",
			content: "MemTotal: 123 mB\n",
			err:     "unknown unit",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mem, swap, err := parseTotalSystemMemory(bytes.NewReader([]byte(tc.content)))
			if len(tc.err) > 0 {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Errorf("parseTotalSystemMemory(%q) invalid error: %v, want: %v", tc.content, err, tc.err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if tc.want != mem || tc.swap != swap {
					t.Errorf("parseTotalSystemMemory(%q) got RAM %d, swap %d, want RAM %d, swap %d", tc.content, mem, swap, tc.want, tc.swap)
				}
			}
		})
	}
}
