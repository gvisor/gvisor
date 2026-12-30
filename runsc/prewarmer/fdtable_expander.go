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

// Binary `fdtable_expander` duplicates FD 0 to the highest FD number that
// `gvisor-sentry-prewarmer` makes room for. It prints the number of voluntary
// context switches of the calling thread during that `dup3` call as
// "nvcsw=N".
//
// Started directly, the `dup3` call grows the FD table of a multi-threaded
// process, and the kernel waits for an RCU grace period, which is a voluntary
// context switch. Started by the prewarmer, the FD table already holds the FD,
// and the `dup3` call does not wait. See `prewarmer.c`.
package main

import (
	"fmt"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// prewarmedFD must match `PREWARM_MIN_FD` in prewarmer.c.
// LINT.IfChange
const prewarmedFD = 255

// LINT.ThenChange(prewarmer.c)

func main() {
	// RUSAGE_THREAD counts the context switches of the calling thread.
	runtime.LockOSThread()
	// The first getrusage calls fault in the memory of before and after, so
	// the measured getrusage calls do not sleep on a page fault.
	var before, after unix.Rusage
	for _, ru := range [...]*unix.Rusage{&before, &after, &before} {
		if err := unix.Getrusage(unix.RUSAGE_THREAD, ru); err != nil {
			fmt.Fprintf(os.Stderr, "fdtable_expander: getrusage: %v\n", err)
			os.Exit(1)
		}
	}
	// A raw system call does not tell the Go scheduler, so the scheduler
	// cannot put this thread to sleep during the call.
	_, _, errno := unix.RawSyscall(unix.SYS_DUP3, 0, prewarmedFD, unix.O_CLOEXEC)
	if err := unix.Getrusage(unix.RUSAGE_THREAD, &after); err != nil {
		fmt.Fprintf(os.Stderr, "fdtable_expander: getrusage: %v\n", err)
		os.Exit(1)
	}
	if errno != 0 {
		fmt.Fprintf(os.Stderr, "fdtable_expander: dup3(0, %d): %v\n", prewarmedFD, errno)
		os.Exit(1)
	}
	fmt.Printf("nvcsw=%d\n", after.Nvcsw-before.Nvcsw)
}
