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

package arch

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/limits"
)

func TestMmapLayoutRoundsPlatformBoundsInwards(t *testing.T) {
	page := hostarch.Addr(hostarch.PageSize)
	end := min(hostarch.Addr(linux.TaskSize()), 1<<47) - page
	var c Context64
	l, err := c.NewMmapLayout(page+1, end-1, limits.NewLimitSet())
	if err != nil {
		t.Fatal(err)
	}
	if !l.Valid() || l.MinAddr != 2*page || l.MaxAddr != end-page {
		t.Errorf("NewMmapLayout(%#x, %#x) = %+v, want usable range [%#x, %#x)", page+1, end-1, l, 2*page, end-page)
	}
}
