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

package shm

import (
	"math"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
)

func TestSegmentPageRoundingOverflow(t *testing.T) {
	r := NewRegistry(nil)
	ctx := context.Background()
	r.MaxSegmentBytes.Store(math.MaxUint64 - 1)
	if _, err := r.FindOrCreate(ctx, 1, 0, math.MaxUint64, 0600, true, false, false); err != linuxerr.EINVAL {
		t.Fatalf("size above shmmax: got %v, want EINVAL", err)
	}
	r.MaxSegmentBytes.Store(math.MaxUint64)
	if _, err := r.FindOrCreate(ctx, 1, 0, math.MaxUint64, 0600, true, false, false); err != linuxerr.ENOSPC {
		t.Fatalf("page rounding overflow at shmmax: got %v, want ENOSPC", err)
	}
}

func TestSegmentCreationLimits(t *testing.T) {
	r := NewRegistry(nil)
	ctx := context.Background()
	size := uint64(hostarch.PageSize) + 1
	r.MaxSegmentBytes.Store(size - 1)
	if _, err := r.FindOrCreate(ctx, 1, 0, size, 0600, true, true, false); err != linuxerr.EINVAL {
		t.Fatalf("over byte limit: got %v, want EINVAL", err)
	}
	r.MaxSegmentBytes.Store(size)
	r.MaxPages.Store(1)
	if _, err := r.FindOrCreate(ctx, 1, 0, size, 0600, true, true, false); err != linuxerr.ENOSPC {
		t.Fatalf("over rounded page limit: got %v, want ENOSPC", err)
	}
	r.MaxPages.Store(2)
	r.MaxSegments.Store(0)
	if _, err := r.FindOrCreate(ctx, 1, 0, size, 0600, true, true, false); err != linuxerr.ENOSPC {
		t.Fatalf("no available IDs: got %v, want ENOSPC", err)
	}
	if got := r.ShmInfo(); got.UsedIDs != 0 || got.ShmTot != 0 {
		t.Fatalf("failed allocations consumed resources: %+v", got)
	}
}
