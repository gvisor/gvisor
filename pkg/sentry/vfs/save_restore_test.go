// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package vfs

import (
	"errors"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
)

type restoreTestFilesystem struct {
	dentryTestFilesystem
	complete     func() error
	dependencies func() error
}

func (*restoreTestFilesystem) PrepareSave(context.Context, PrepareSaveOptions) error { return nil }
func (*restoreTestFilesystem) BeforeResume(context.Context)                          {}
func (fs *restoreTestFilesystem) CompleteRestore(context.Context, CompleteRestoreOptions) error {
	return fs.complete()
}
func (fs *restoreTestFilesystem) CompleteRestoreDependencies(context.Context, CompleteRestoreOptions) error {
	return fs.dependencies()
}

func TestRestoreDependencies(t *testing.T) {
	for _, fail := range []string{"", "layers", "dependencies"} {
		t.Run(fail, func(t *testing.T) {
			ctx := contexttest.Context(t)
			vfsObj := &VirtualFilesystem{filesystems: make(map[*Filesystem]struct{})}
			const count = 3
			completed, dependencies := 0, 0
			for i := 0; i < count; i++ {
				fs := &restoreTestFilesystem{
					complete: func() error {
						completed++
						if fail == "layers" {
							return linuxerr.EINTR
						}
						return nil
					},
					dependencies: func() error {
						if completed != count {
							t.Errorf("dependencies restored after %d of %d layers", completed, count)
						}
						dependencies++
						if fail == "dependencies" {
							return linuxerr.EINTR
						}
						return nil
					},
				}
				fs.vfsfs.Init(vfsObj, dentryTestFilesystemType{}, fs)
				defer fs.vfsfs.DecRef(ctx)
			}
			err := vfsObj.CompleteRestore(ctx, &CompleteRestoreOptions{})
			if fail == "" {
				if err != nil || completed != count || dependencies != count {
					t.Fatalf("restore: error=%v, layers=%d, dependencies=%d", err, completed, dependencies)
				}
			} else if !errors.Is(err, linuxerr.EINTR) {
				t.Fatalf("restore error=%v, want EINTR", err)
			}
			if fail == "layers" && dependencies != 0 {
				t.Fatal("dependency phase ran after a failed layer restore")
			}
		})
	}
}
