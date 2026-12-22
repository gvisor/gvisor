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

package specutils_test

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/specutils"
)

func init() {
	// Pin main to the initial thread so tests that lock an OS thread run on
	// non-leader threads.
	runtime.LockOSThread()
}

func TestApplyNSRestoresThreadNamespace(t *testing.T) {
	if os.Getuid() != 0 {
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestApplyNSRestoresThreadNamespace$", "-test.v")
		for _, env := range os.Environ() {
			if strings.HasPrefix(env, "TEST_PREMATURE_EXIT_FILE=") ||
				strings.HasPrefix(env, "XML_OUTPUT_FILE=") ||
				strings.HasPrefix(env, "GUNIT_OUTPUT=") {
				continue
			}
			cmd.Env = append(cmd.Env, env)
		}
		cmd.SysProcAttr = &unix.SysProcAttr{
			Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNET,
			UidMappings: []syscall.SysProcIDMap{
				{ContainerID: 0, HostID: os.Getuid(), Size: 1},
			},
			GidMappings: []syscall.SysProcIDMap{
				{ContainerID: 0, HostID: os.Getgid(), Size: 1},
			},
			GidMappingsEnableSetgroups: false,
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.ENOSYS) {
				testutil.SkipWithoutNamespaces(t, "user namespace unsupported: %v", err)
			}
			t.Fatalf("subtest in userns failed (%v):\n%s", err, out)
		}
		return
	}

	runtime.LockOSThread()
	restoreFailed := false
	defer func() {
		if !restoreFailed {
			runtime.UnlockOSThread()
		}
	}()
	if unix.Gettid() == os.Getpid() {
		t.Fatalf("test goroutine ran on thread group leader (tid=%d)", unix.Gettid())
	}

	origNS, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening original netns: %v", err)
	}
	defer unix.Close(origNS)
	defer func() {
		if err := unix.Setns(origNS, unix.CLONE_NEWNET); err != nil {
			restoreFailed = true
			t.Errorf("restoring original netns: %v", err)
		}
	}()

	// Put this thread into its own network namespace, distinct from the
	// thread group leader's namespace at /proc/self/ns/net.
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.ENOSYS) {
			testutil.SkipWithoutNamespaces(t, "unshare(CLONE_NEWNET): %v", err)
		}
		t.Fatalf("unshare(CLONE_NEWNET): %v", err)
	}

	leaderNS, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatalf("readlink(/proc/self/ns/net): %v", err)
	}
	threadNS, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatalf("readlink(/proc/thread-self/ns/net): %v", err)
	}
	if threadNS == leaderNS {
		t.Fatalf("thread netns %q equals leader netns %q after unshare", threadNS, leaderNS)
	}

	// Join the leader's network namespace via ApplyNS, then restore.
	restore, err := specutils.ApplyNS(specs.LinuxNamespace{
		Type: specs.NetworkNamespace,
		Path: "/proc/self/ns/net",
	})
	if err != nil {
		t.Fatalf("ApplyNS: %v", err)
	}
	joinedNS, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatalf("readlink(/proc/thread-self/ns/net): %v", err)
	}
	if joinedNS != leaderNS {
		t.Errorf("after ApplyNS, thread netns = %q, want %q", joinedNS, leaderNS)
	}

	if err := restore(); err != nil {
		restoreFailed = true
		t.Fatalf("restore: %v", err)
	}
	restoredNS, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatalf("readlink(/proc/thread-self/ns/net): %v", err)
	}
	if restoredNS != threadNS {
		t.Errorf("after restore, thread netns = %q, want %q (leader netns is %q)", restoredNS, threadNS, leaderNS)
	}
}
