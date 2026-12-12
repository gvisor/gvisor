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

package erofs

import (
	"testing"

	"gvisor.dev/gvisor/pkg/erofs"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

func TestOverlayDentryCacheLimit(t *testing.T) {
	image := newTestImage(0, erofs.InodeCompact{
		Format: erofs.InodeDataLayoutFlatPlain << erofs.InodeDataLayoutBit,
	})
	fd := openTestFile(t, image)
	limiter := fd.vfsfd.Mount().Filesystem().Impl().(vfs.FilesystemImplOverlayDentryCacheLimit)
	if got := limiter.OverlayDentryCacheLimit(); got != defaultMaxCachedDentries {
		t.Errorf("OverlayDentryCacheLimit() = %d, want %d", got, defaultMaxCachedDentries)
	}
}
