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

package linux

import (
	"fmt"
	"testing"

	"golang.org/x/sys/unix"
)

func TestProbeARM64TaskSize(t *testing.T) {
	for _, tc := range []struct {
		pageSize uintptr
		vaBits   uint
	}{
		{16 << 10, 36},
		{16 << 10, 47},
		{16 << 10, 48},
		{16 << 10, 52},
		{4 << 10, 39},
		{4 << 10, 48},
		{4 << 10, 52},
		{64 << 10, 42},
		{64 << 10, 48},
		{64 << 10, 52},
	} {
		t.Run(fmt.Sprintf("%dKiB/%dVA", tc.pageSize>>10, tc.vaBits), func(t *testing.T) {
			want := uintptr(1) << tc.vaBits
			if got := probeTaskSize(tc.pageSize, arm64MmapProbe(tc.pageSize, want)); got != want {
				t.Errorf("probeTaskSize = %#x, want %#x", got, want)
			}
		})
	}
}

func TestProbeARM64UnknownTaskSize(t *testing.T) {
	const pageSize = 16 << 10
	for _, bound := range []uintptr{1 << 35, 1<<47 + pageSize} {
		t.Run(fmt.Sprintf("%#x", bound), func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("probeTaskSize accepted an unknown native bound")
				}
			}()
			probeTaskSize(pageSize, arm64MmapProbe(pageSize, bound))
		})
	}
}

func arm64MmapProbe(pageSize, bound uintptr) func(uintptr, uintptr) unix.Errno {
	return func(addr, length uintptr) unix.Errno {
		length = (length + pageSize - 1) &^ (pageSize - 1)
		if addr > bound-length {
			return unix.ENOMEM
		}
		if addr%pageSize != 0 {
			return unix.EINVAL
		}
		return 0
	}
}
