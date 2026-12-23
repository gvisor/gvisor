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

// Package busybox finds the BusyBox programs of //test/busybox:bin.
package busybox

import (
	"fmt"
	"path/filepath"

	"gvisor.dev/gvisor/pkg/test/testutil"
)

// Dir returns a directory that contains the BusyBox programs as regular
// files, for a sandbox to mount at /bin.
//
// In a runfiles tree, each program can be a symlink to an absolute path in
// the Bazel output tree, which a sandbox that mounts the runfiles directory
// cannot resolve. Thus Dir returns the directory of the symlink targets.
func Dir() (string, error) {
	bin, err := testutil.FindFile("test/busybox/bin")
	if err != nil {
		return "", err
	}
	sh, err := filepath.EvalSymlinks(filepath.Join(bin, "sh"))
	if err != nil {
		return "", fmt.Errorf("resolving BusyBox sh: %w", err)
	}
	return filepath.Dir(sh), nil
}
