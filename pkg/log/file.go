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

package log

import (
	"fmt"
	"os"
)

// FileOpts contains options for creating a log file.
type FileOpts interface {
	// Build constructs the log file path based on the given pattern.
	Build(logPattern string) string
}

// DefaultFileOpts is the default implementation of FileOpts which supports no
// variable substitution.
type DefaultFileOpts struct{}

// Build implements FileOpts.Build.
func (f *DefaultFileOpts) Build(logPattern string) string {
	return logPattern
}

// OpenFile opens a log file using the specified flags. It uses `opts` to
// construct the log file path based on the given `logPattern`. Missing parent
// directories are created.
//
// On Linux, trailing slashes and directory-only leaves are rejected, and:
//   - "/dev/stdout", "/dev/stderr", "/dev/fd/{1,2}", "/proc/self/fd/{1,2}", and
//     "/proc/thread-self/fd/{1,2}" (without "..") are opened as-is.
//   - Otherwise, parent directories are resolved by the kernel normally, the
//     final path component must not be a symlink, and the file must be a
//     regular file or /dev/null and not on a kernel-control filesystem such as
//     procfs or sysfs.
func OpenFile(logPattern string, flags int, opts FileOpts) (*os.File, error) {
	if len(logPattern) == 0 {
		return nil, nil
	}

	// Replace variables in the log pattern.
	logPath := opts.Build(logPattern)

	f, err := openLogFile(logPath, flags)
	if err != nil {
		return nil, fmt.Errorf("error opening file %q: %w", logPath, err)
	}
	return f, nil
}
