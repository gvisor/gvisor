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

//go:build arm64
// +build arm64

package kvm

import (
	"context"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// sigillFallbackChildEnv marks the re-executed child in
// TestBluepillArm64SigillFallback.
const sigillFallbackChildEnv = "GVISOR_TEST_KVM_ARM64_SIGILL_FALLBACK"

// TestBluepillArm64SigillFallback verifies that the SIGILL handler is
// installed during KVM initialization rather than package initialization,
// and that a SIGILL that is not a bluepill trap reaches the previous handler
// with the interrupted context intact for sigreturn.
func TestBluepillArm64SigillFallback(t *testing.T) {
	if os.Getenv(sigillFallbackChildEnv) == "1" {
		bluepillArm64SigillFallbackChild(t)
		return
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestBluepillArm64SigillFallback$")
	cmd.Env = append(os.Environ(), sigillFallbackChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("bluepill SIGILL fallback child failed: %v\n%s", err, out)
	}
}

// bluepillArm64SigillFallbackChild runs in the re-executed child of
// TestBluepillArm64SigillFallback.
func bluepillArm64SigillFallbackChild(t *testing.T) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGILL)
	defer signal.Stop(ch)

	if savedHandler != 0 {
		t.Fatalf("savedHandler = %#x before handler installation, want 0", savedHandler)
	}
	expectSigill(t, ch, "before handler installation")

	if err := installBluepillHandler(); err != nil {
		t.Fatalf("installBluepillHandler: %v", err)
	}
	installed := savedHandler
	if installed == 0 {
		t.Fatal("savedHandler = 0 after handler installation")
	}
	expectSigill(t, ch, "after handler installation")
	expectSigillTgkill(t, ch, "after handler installation (tgkill)")

	if err := installBluepillHandler(); err != nil {
		t.Fatalf("second installBluepillHandler: %v", err)
	}
	if savedHandler != installed {
		t.Fatalf("savedHandler = %#x after second install, want %#x", savedHandler, installed)
	}
}

// expectSigill delivers SIGILL to the current process and waits for it on ch.
// It works with the Go runtime handler and with the bluepill handler, which
// forwards foreign SIGILLs to the previous handler.
func expectSigill(t *testing.T, ch <-chan os.Signal, when string) {
	t.Helper()
	if err := syscall.Kill(os.Getpid(), syscall.SIGILL); err != nil {
		t.Fatalf("kill(SIGILL) %s: %v", when, err)
	}
	expectSigillOnCh(t, ch, when)
}

// expectSigillTgkill delivers SIGILL to the current thread with tgkill(2)
// and waits for it on ch. Unlike a synchronous fault, a tgkill-generated
// SIGILL carries si_code=SI_TKILL, so the bluepill handler must forward it
// to the previous handler even though it is thread-directed like a real
// bluepill trap.
func expectSigillTgkill(t *testing.T, ch <-chan os.Signal, when string) {
	t.Helper()
	if err := unix.Tgkill(unix.Getpid(), unix.Gettid(), unix.SIGILL); err != nil {
		t.Fatalf("tgkill(SIGILL) %s: %v", when, err)
	}
	expectSigillOnCh(t, ch, when)
}

// expectSigillOnCh waits for a SIGILL delivery on ch.
func expectSigillOnCh(t *testing.T, ch <-chan os.Signal, when string) {
	t.Helper()
	select {
	case got := <-ch:
		if got != syscall.SIGILL {
			t.Fatalf("signal %s = %v, want SIGILL", when, got)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for SIGILL %s", when)
	}
}
