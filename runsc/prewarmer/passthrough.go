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

// Binary `passthrough` execs the binary at FD `SENTRY_EXE_FD` with its own
// argv and environment, like `gvisor-sentry-prewarmer` does, but does not
// expand its FD table first. It does not open FDs at high numbers.
package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// sentryExeFD must match `SENTRY_EXE_FD` in prewarmer.c.
// LINT.IfChange
const sentryExeFD = 3

// LINT.ThenChange(prewarmer.c)

func main() {
	if _, err := unix.FcntlInt(sentryExeFD, unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
		fmt.Fprintf(os.Stderr, "passthrough: FD %d is not open: %v\n", sentryExeFD, err)
		os.Exit(1)
	}
	err := unix.Exec(fmt.Sprintf("/proc/self/fd/%d", sentryExeFD), os.Args, os.Environ())
	fmt.Fprintf(os.Stderr, "passthrough: exec failed: %v\n", err)
	os.Exit(127)
}
