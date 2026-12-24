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

package proc

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/pkg/protobuf/types"
	"github.com/containerd/containerd/v2/pkg/stdio"
	"github.com/containerd/errdefs"
	runc "github.com/containerd/go-runc"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/shim/v1/extension"
	"gvisor.dev/gvisor/pkg/shim/v1/runsccmd"
)

func BenchmarkRuntimeLockUncontended(b *testing.B) {
	p := New("bench", nil, stdio.Stdio{})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, unlock, err := p.lockRuntime(context.Background())
		if err != nil {
			b.Fatal(err)
		}
		unlock()
	}
}

func BenchmarkRuntimeLockContended(b *testing.B) {
	p := New("bench", nil, stdio.Stdio{})
	b.SetParallelism(8)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, unlock, err := p.lockRuntime(context.Background())
			if err != nil {
				b.Error(err)
				return
			}
			time.Sleep(time.Microsecond)
			unlock()
		}
	})
}

func BenchmarkRuntimeLockBurst(b *testing.B) {
	p := New("bench", nil, stdio.Stdio{})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, release, err := p.lockRuntime(context.Background())
		if err != nil {
			b.Fatal(err)
		}
		var ready, finished sync.WaitGroup
		ready.Add(32)
		finished.Add(32)
		for j := 0; j < 32; j++ {
			go func() {
				defer finished.Done()
				ready.Done()
				_, unlock, err := p.lockRuntime(context.Background())
				if err != nil {
					b.Error(err)
					return
				}
				unlock()
			}()
		}
		ready.Wait()
		time.Sleep(time.Millisecond)
		release()
		finished.Wait()
	}
}

func TestRuntimeLockCancellationHandoff(t *testing.T) {
	t.Parallel()
	p := New("test", nil, stdio.Stdio{})
	for i := 0; i < 100; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		p.mu.Lock()
		result := make(chan error, 1)
		go func() {
			result <- p.RuntimeCall(ctx, func(context.Context, *runsccmd.Runsc) error {
				return errors.New("canceled operation entered runtime")
			})
		}()
		cancel()
		p.mu.Unlock()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatalf("iteration %d: canceled operation returned %v", i, err)
		}
		if err := p.RuntimeCall(context.Background(), func(context.Context, *runsccmd.Runsc) error { return nil }); err != nil {
			t.Fatalf("iteration %d: cancellation lost the lock permit: %v", i, err)
		}
	}
}

func testPidfd(t *testing.T, pid int) int {
	t.Helper()
	fd, err := unix.PidfdOpen(pid, 0)
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EINVAL) {
		t.Skipf("pidfd unavailable: %v", err)
	}
	if err != nil {
		t.Fatalf("pidfd_open: %v", err)
	}
	if err := unix.PidfdSendSignal(fd, 0, nil, 0); err != nil {
		_ = unix.Close(fd)
		if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			t.Skipf("pidfd signals unavailable: %v", err)
		}
		t.Fatalf("pidfd_send_signal: %v", err)
	}
	return fd
}

type testProcessMonitor struct{}

func (testProcessMonitor) Subscribe() chan runc.Exit  { return make(chan runc.Exit) }
func (testProcessMonitor) Unsubscribe(chan runc.Exit) {}

func TestMain(m *testing.M) {
	flag.Parse()
	// The tests mostly wait for timeouts, not for CPUs, so do not limit how
	// many of them run at once unless -test.parallel is set.
	parallelSet := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "test.parallel" {
			parallelSet = true
		}
	})
	if !parallelSet {
		if err := flag.Set("test.parallel", strconv.Itoa(math.MaxInt32)); err != nil {
			panic(err)
		}
	}
	// The test binary acts as a helper when a test runs it as runsc. See
	// init.
	if err := os.Setenv("GVISOR_SHIM_TEST_RUNTIME_HELPER", "1"); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

// testTimeouts returns short timeouts for tests.
func testTimeouts() timeouts {
	return timeouts{
		runsc:           200 * time.Millisecond,
		longRunsc:       200 * time.Millisecond,
		fuseWatchdog:    50 * time.Millisecond,
		fuseKill:        100 * time.Millisecond,
		fuseKillSIGKILL: 50 * time.Millisecond,
		fuseKillAll:     25 * time.Millisecond,
	}
}

func TestTimeoutOrder(t *testing.T) {
	t.Parallel()
	for name, timeouts := range map[string]timeouts{
		"Default":   defaultTimeouts,
		"Test":      testTimeouts(),
		"Cause":     causeTimeouts(),
		"Unbounded": unboundedTimeouts(),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if timeouts.longRunsc < timeouts.runsc {
				t.Errorf("longRunsc %v < runsc %v", timeouts.longRunsc, timeouts.runsc)
			}
			for field, watchdog := range map[string]time.Duration{
				"fuseWatchdog":    timeouts.fuseWatchdog,
				"fuseKill":        timeouts.fuseKill,
				"fuseKillSIGKILL": timeouts.fuseKillSIGKILL,
				"fuseKillAll":     timeouts.fuseKillAll,
			} {
				if watchdog <= 0 || watchdog >= timeouts.runsc {
					t.Errorf("%s %v is not in (0, runsc %v)", field, watchdog, timeouts.runsc)
				}
			}
		})
	}
}

// timeOutIOWait makes p's deletion end with the shim deadline's cause once it
// starts to wait for IO, and returns the context to pass to Delete. Delete's
// runsc kill shares that deadline, so a real deadline cannot end only the IO
// wait.
func timeOutIOWait(t *testing.T, p *Init) context.Context {
	p.timeouts.runsc = unboundedRunscTimeout
	ctx, cancel := context.WithCancelCause(context.Background())
	t.Cleanup(func() { cancel(nil) })
	p.ioWaitStarted = func() { cancel(errRunscTimeout) }
	return ctx
}

// unboundedRunscTimeout is the shim deadline of tests in which a fake runsc
// must return. It is longer than the test runner's timeout, so that a loaded
// machine can only make such a test slower.
const unboundedRunscTimeout = 24 * time.Hour

// writeExecutable writes an executable file. It holds syscall.ForkLock, so
// that no process that a parallel test forks inherits the open file. Such a
// process makes exec of the file fail with ETXTBSY until it calls exec itself.
func writeExecutable(path string, data []byte) error {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	return os.WriteFile(path, data, 0o755)
}

// writeFakeRunsc writes a shell script to a new file and returns its path.
func writeFakeRunsc(t *testing.T, script string) string {
	t.Helper()
	fake := filepath.Join(t.TempDir(), "fake-runsc")
	if err := writeExecutable(fake, []byte("#!/bin/sh\n"+script+"\n")); err != nil {
		t.Fatalf("write fake runsc: %v", err)
	}
	return fake
}

// wedgedRunsc is a fake runsc script that never returns.
const wedgedRunsc = "exec >/dev/null 2>&1\nexec sleep infinity"

// deleteHangsRunsc returns a fake runsc script that appends a line to marker
// and never returns for runsc delete, and succeeds for other commands.
func deleteHangsRunsc(marker string) string {
	return "for arg do\nif [ \"$arg\" = delete ]; then\necho delete >> " + strconv.Quote(marker) + "\n" + wedgedRunsc + "\nfi\ndone\nexit 0"
}

// requireCause checks that err wraps errRunscTimeout, or, if callerDeadline is
// set, context.DeadlineExceeded but not errRunscTimeout.
func requireCause(t *testing.T, err error, callerDeadline bool) {
	t.Helper()
	if callerDeadline {
		if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errRunscTimeout) {
			t.Fatalf("error = %v, want caller deadline", err)
		}
	} else if !errors.Is(err, errRunscTimeout) {
		t.Fatalf("error = %v, want %v", err, errRunscTimeout)
	}
}

// waitForFile waits until path exists.
func waitForFile(path string) {
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

// cancelOnFile calls cancel once path exists. It stops looking when the test
// ends.
func cancelOnFile(t *testing.T, path string, cancel func()) {
	stop := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			if _, err := os.Stat(path); err == nil {
				cancel()
				return
			}
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	t.Cleanup(func() {
		close(stop)
		<-stopped
	})
}

// newRuntimeWedgedInit returns a running Init with test timeouts whose runsc
// never returns.
func newRuntimeWedgedInit(t *testing.T) *Init {
	t.Helper()
	p := New("test", &runsccmd.Runsc{Command: writeFakeRunsc(t, wedgedRunsc), Root: t.TempDir()}, stdio.Stdio{})
	p.timeouts = testTimeouts()
	p.unmountRootfs = func(string, int) error { return nil }
	p.initState = &runningState{p: p}
	return p
}

func init() {
	if os.Getenv("GVISOR_SHIM_TEST_RUNTIME_HELPER") == "1" {
		if filepath.Base(os.Args[0]) == "runsc-sandbox" {
			gate := os.NewFile(3, "sandbox-gate")
			token := make([]byte, 1)
			if _, err := gate.Read(token); err == nil && token[0] == 'E' {
				path, err := exec.LookPath("sleep")
				if err != nil || unix.Exec(path, []string{"sleep", "infinity"}, os.Environ()) != nil {
					os.Exit(2)
				}
			}
			_ = gate.Close()
		}
		os.Exit(0)
	}
}

func sandboxIdentityProcess(t *testing.T, bundle, executable string) (*exec.Cmd, *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	process := exec.Command(executable, "--bundle="+bundle)
	if executable == "/bin/sh" {
		process = exec.Command("/bin/sh", "-c", "read token <&3", "--bundle="+bundle)
	}
	process.Args[0] = "runsc-sandbox"
	process.ExtraFiles = []*os.File{r}
	if err := process.Start(); err != nil {
		r.Close()
		w.Close()
		t.Fatal(err)
	}
	r.Close()
	t.Cleanup(func() {
		_ = w.Close()
		_ = process.Process.Kill()
		_ = process.Wait()
	})
	// Start can return before exec sets the new command line, and until
	// then the command line reads as empty. The command line of a process
	// that exited also reads as empty.
	pid := process.Process.Pid
	for {
		cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if err != nil {
			t.Fatal(err)
		}
		if len(cmdline) > 0 {
			return process, w
		}
		requireNotExited(t, pid)
		time.Sleep(time.Millisecond)
	}
}

// requireNotExited fails the test if the process pid exited.
func requireNotExited(t *testing.T, pid int) {
	t.Helper()
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatal(err)
	}
	// The state follows the command name, which is in parentheses.
	if i := bytes.LastIndexByte(stat, ')'); i < 0 || i+2 >= len(stat) || stat[i+2] == 'Z' {
		t.Fatalf("process %d exited: %s", pid, stat)
	}
}

// TestCreatePinsOnlyMatchingSandbox does not run in parallel because some of
// its subtests call t.Setenv.
func TestCreatePinsOnlyMatchingSandbox(t *testing.T) {
	probe := testPidfd(t, os.Getpid())
	_ = unix.Close(probe)
	for _, name := range []string{"Matching", "MatchingSymlink", "MatchingPATH", "MatchingBundleSymlink", "MatchingBundleTrailingSlash", "MatchingBundleRelative", "WrongBundle", "UnrelatedProcess", "SpoofedExecutable", "FailedIO", "Sidecar", "PluginSidecar", "OverrideSidecar", "LinkedSidecar", "WrongSidecar"} {
		t.Run(name, func(t *testing.T) {
			// t.Setenv changes the environment of the whole process.
			if name != "MatchingPATH" && name != "OverrideSidecar" {
				t.Parallel()
			}
			p := newRuntimeWedgedInit(t)
			p.timeouts.longRunsc = unboundedRunscTimeout
			p.Sandbox = true
			p.Platform = fakePlatform{}
			p.Bundle = t.TempDir()
			t.Cleanup(p.closeIO)
			t.Cleanup(p.closeSandboxPidfd)
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			p.runtime.Command = exe
			processExe := exe
			bundle := p.Bundle
			switch name {
			case "MatchingBundleSymlink":
				bundle = filepath.Join(t.TempDir(), "bundle-link")
				if err := os.Symlink(p.Bundle, bundle); err != nil {
					t.Fatal(err)
				}
			case "MatchingBundleTrailingSlash":
				bundle += "/"
			case "MatchingBundleRelative":
				cwd, err := os.Getwd()
				if err != nil {
					t.Fatal(err)
				}
				bundle, err = filepath.Rel(cwd, bundle)
				if err != nil {
					t.Fatal(err)
				}
			}
			if name == "WrongBundle" {
				bundle = t.TempDir()
			}
			if name == "SpoofedExecutable" {
				processExe = "/bin/sh"
			}
			if strings.HasSuffix(name, "Sidecar") {
				payload, err := os.ReadFile(exe)
				if err != nil {
					t.Fatal(err)
				}
				cli := filepath.Join(t.TempDir(), "runsc")
				if err := writeExecutable(cli, payload); err != nil {
					t.Fatal(err)
				}
				p.runtime.Command = cli
				dir := filepath.Join(filepath.Dir(cli), "gvisor-bin")
				if name == "OverrideSidecar" {
					dir = t.TempDir()
					t.Setenv("GVISOR_SIDECAR_BINARIES_DIR", dir)
				}
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				sentryName := "gvisor_sentry"
				if name == "PluginSidecar" {
					sentryName = "gvisor_sentry_plugin_stack"
				}
				processExe = filepath.Join(dir, sentryName)
				if err := writeExecutable(processExe, payload); err != nil {
					t.Fatal(err)
				}
				if name == "WrongSidecar" {
					processExe = filepath.Join(t.TempDir(), sentryName)
					if err := writeExecutable(processExe, payload); err != nil {
						t.Fatal(err)
					}
				}
				if name == "LinkedSidecar" {
					link := filepath.Join(t.TempDir(), "runsc")
					if err := os.Symlink(cli, link); err != nil {
						t.Fatal(err)
					}
					p.runtime.Command = link
				}
			}
			if name == "MatchingSymlink" || name == "MatchingPATH" {
				link := filepath.Join(t.TempDir(), "runsc")
				if err := os.Symlink(exe, link); err != nil {
					t.Fatal(err)
				}
				p.runtime.Command = link
				if name == "MatchingPATH" {
					t.Setenv("PATH", filepath.Dir(link)+":"+os.Getenv("PATH"))
					p.runtime.Command = "runsc"
				}
			}
			process, _ := sandboxIdentityProcess(t, bundle, processExe)
			pid := process.Process.Pid
			if name == "UnrelatedProcess" {
				pid = os.Getpid()
			}
			if err := os.WriteFile(filepath.Join(p.Bundle, "init.pid"), []byte(strconv.Itoa(pid)), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := &CreateConfig{ID: p.id, Bundle: p.Bundle}
			if name == "FailedIO" {
				cfg.Stdin = filepath.Join(t.TempDir(), "missing-fifo")
			}
			err = p.Create(context.Background(), cfg)
			if name == "FailedIO" {
				if err == nil {
					t.Fatal("Create succeeded with missing stdin FIFO")
				}
			} else if err != nil {
				t.Fatalf("Create: %v", err)
			}
			want := strings.HasPrefix(name, "Matching") || strings.HasSuffix(name, "Sidecar") && name != "WrongSidecar"
			if got := p.sandboxPidfd >= 0; got != want {
				t.Fatalf("Create retained pidfd = %v, want %v", got, want)
			}
		})
	}
}

func TestPinnedSandboxRemainsOwnedAcrossExec(t *testing.T) {
	t.Parallel()
	p := newRuntimeWedgedInit(t)
	p.timeouts.longRunsc = unboundedRunscTimeout
	wedgedCommand := p.runtime.Command
	p.Sandbox = true
	p.Bundle = t.TempDir()
	p.Platform = fakePlatform{}
	t.Cleanup(p.closeIO)
	t.Cleanup(p.closeSandboxPidfd)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	sandbox, gate := sandboxIdentityProcess(t, p.Bundle, exe)
	if err := os.WriteFile(filepath.Join(p.Bundle, "init.pid"), []byte(strconv.Itoa(sandbox.Process.Pid)), 0o600); err != nil {
		t.Fatal(err)
	}
	p.runtime.Command = exe
	if err := p.Create(context.Background(), &CreateConfig{ID: p.id, Bundle: p.Bundle}); err != nil {
		t.Fatal(err)
	}
	if p.sandboxPidfd < 0 {
		t.Fatal("Create did not retain the matching sandbox pidfd")
	}
	neighbor := exec.Command("sleep", "infinity")
	if err := neighbor.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = neighbor.Process.Kill(); _ = neighbor.Wait() })
	sleepPath, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatal(err)
	}
	sleepExe, err := os.Stat(sleepPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gate.Write([]byte{'E'}); err != nil {
		t.Fatal(err)
	}
	// Wait until the sandbox execs sleep with its original PID.
	for {
		actual, err := os.Stat(fmt.Sprintf("/proc/%d/exe", p.pid))
		if err == nil && os.SameFile(sleepExe, actual) {
			break
		}
		requireNotExited(t, p.pid)
		time.Sleep(10 * time.Millisecond)
	}
	if exited, err := pidfdExited(p.sandboxPidfd); err != nil || exited {
		t.Fatalf("pidfd lost the live sandbox across exec: %t, %v", exited, err)
	}
	p.runtime.Command = wedgedCommand
	if err := p.Kill(context.Background(), uint32(unix.SIGKILL), true); err == nil {
		t.Fatal("Kill succeeded against wedged runsc")
	}
	requireKilled(t, sandbox)
	if err := neighbor.Process.Signal(unix.Signal(0)); err != nil {
		t.Fatalf("neighbor was affected by sandbox teardown: %v", err)
	}
}

// TestFuseStatusRetryPreservesOutcome checks that the state query that follows
// a FUSE abort keeps the result of runsc. The FUSE watchdog stops the first
// query, and the retry has the same time limit. If the limit stops the retry
// too, the test tries again with a doubled limit.
func TestFuseStatusRetryPreservesOutcome(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"Stopped", "Error", "Running"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result := "echo '{\"status\":\"running\"}'"
			switch name {
			case "Stopped":
				result = "echo 'does not exist' >&2; exit 1"
			case "Error":
				result = "echo 'unexpected state failure' >&2; exit 1"
			}
			// attempt runs Status once and reports whether the retry returned
			// before its time limit.
			attempt := func(shift uint) bool {
				p := newRuntimeWedgedInit(t)
				p.timeouts.fuseWatchdog = 250 * time.Millisecond << shift
				p.timeouts.runsc = unboundedRunscTimeout
				p.FuseAbort = true
				flag := filepath.Join(t.TempDir(), "first-call")
				p.runtime.Command = writeFakeRunsc(t, "if [ ! -e '"+flag+"' ]; then : > '"+flag+"'; "+strings.ReplaceAll(wedgedRunsc, "\n", "; ")+"; fi\n"+result)
				status, err := p.Status(context.Background())
				if errors.Is(err, errRunscTimeout) {
					t.Logf("the retry did not return with a FUSE watchdog of %v: %v", p.timeouts.fuseWatchdog, err)
					return false
				}
				if name == "Error" {
					if err == nil || !strings.Contains(err.Error(), "unexpected state failure") {
						t.Fatalf("Status = %q, %v, want retry error", status, err)
					}
				} else {
					want := statusRunning
					if name == "Stopped" {
						want = statusStopped
					}
					if err != nil || status != want {
						t.Fatalf("Status = %q, %v, want %q", status, err, want)
					}
				}
				return true
			}
			for shift := uint(0); !attempt(shift); shift++ {
				if shift+1 == maxAttempts {
					t.Fatalf("the retry did not return in %d attempts", maxAttempts)
				}
			}
		})
	}
}

func TestExecCanceledCallerDoesNotWaitBehindLock(t *testing.T) {
	t.Parallel()
	e := &execProcess{parent: newRuntimeWedgedInit(t)}
	e.mu.Lock()
	defer e.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, call := range []func(context.Context) error{e.Start, e.Delete, func(ctx context.Context) error {
		return e.Kill(ctx, uint32(unix.SIGKILL), true)
	}} {
		if err := call(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("exec error = %v, want cancellation", err)
		}
	}
}

func TestExecDeleteBoundsIOWaitAndCanRetry(t *testing.T) {
	t.Parallel()
	e := &execProcess{parent: newRuntimeWedgedInit(t)}
	e.execState = &execStoppedState{p: e}
	e.wg.Add(1)
	err := e.Delete(context.Background())
	e.wg.Done()
	if !errors.Is(err, errRunscTimeout) {
		t.Fatalf("Delete error = %v, want shim timeout", err)
	}
	e.parent.timeouts.runsc = unboundedRunscTimeout
	if err := e.Delete(context.Background()); err != nil {
		t.Fatalf("Delete retry: %v", err)
	}
}

func TestDeleteClosesPidfdBeforeFailedUnmount(t *testing.T) {
	t.Parallel()
	p := newRuntimeWedgedInit(t)
	p.timeouts.runsc = unboundedRunscTimeout
	p.Sandbox = true
	p.sandboxPidfd = testPidfd(t, os.Getpid())
	t.Cleanup(p.closeSandboxPidfd)
	p.initState = &stoppedState{process: p}
	p.runtime.Command = writeFakeRunsc(t, "exit 0")
	p.unmountRootfs = func(string, int) error { return unix.EBUSY }
	if err := p.Delete(context.Background()); !errors.Is(err, unix.EBUSY) {
		t.Fatalf("Delete error = %v, want unmount failure", err)
	}
	if p.sandboxPidfd != -1 {
		t.Fatal("successful runtime deletion retained its pidfd")
	}
}

func TestInitDeleteBoundsIOWaitAndCanRetry(t *testing.T) {
	t.Parallel()
	p := newRuntimeWedgedInit(t)
	p.Sandbox = true
	_, pipe := pinnedTestProcess(t, p)
	p.initState = &stoppedState{process: p}
	p.runtime.Command = writeFakeRunsc(t, "exit 0")
	p.io = &closerIO{}
	p.wg.Add(1)
	releaseIO := sync.OnceFunc(p.wg.Done)
	t.Cleanup(releaseIO)
	if err := p.Delete(timeOutIOWait(t, p)); !errors.Is(err, errRunscTimeout) {
		t.Fatalf("Delete error = %v, want shim timeout", err)
	}
	if !p.io.(*closerIO).closed {
		t.Fatal("timed-out Delete did not close IO")
	}
	requireLiveProcess(t, pipe)
	releaseIO()
	p.ioWaitStarted = nil
	if err := p.Delete(context.Background()); err != nil {
		t.Fatalf("Delete retry: %v", err)
	}
	if _, ok := p.initState.(*deletedState); !ok {
		t.Fatalf("Delete retry left state %T", p.initState)
	}
}

func TestInitCallsObserveCancellationWhileLocked(t *testing.T) {
	t.Parallel()
	p := newRuntimeWedgedInit(t)
	// The subtests do not run in parallel, because they need the lock that
	// this function releases when it returns.
	p.mu.Lock()
	defer p.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name string
		call func(context.Context) error
	}{
		{"Status", func(ctx context.Context) error { _, err := p.Status(ctx); return err }},
		{"Stats", func(ctx context.Context) error { _, err := p.Stats(ctx, p.id); return err }},
		{"Update", func(ctx context.Context) error { return p.Update(ctx, nil) }},
		{"Start", p.Start},
		{"Restore", func(ctx context.Context) error { return p.Restore(ctx, &extension.RestoreConfig{}) }},
		{"Checkpoint", func(ctx context.Context) error { return p.CheckpointSandbox(ctx, nil) }},
		{"Delete", p.Delete},
		{"Kill", func(ctx context.Context) error { return p.Kill(ctx, uint32(unix.SIGKILL), true) }},
		{"Exec", func(ctx context.Context) error { _, err := p.Exec(ctx, "", nil); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.call(ctx); !errors.Is(err, context.Canceled) {
				t.Fatalf("error = %v, want context.Canceled", err)
			}
		})
	}
}

// deadlineSignal is a context that closes its called channel when its
// Deadline method is first called.
type deadlineSignal struct {
	context.Context
	once   sync.Once
	called chan struct{}
}

func (c *deadlineSignal) Deadline() (time.Time, bool) {
	c.once.Do(func() { close(c.called) })
	return c.Context.Deadline()
}

func TestRuntimeDeadlineIncludesLockWait(t *testing.T) {
	t.Parallel()
	p := New("lock-wait", nil, stdio.Stdio{})
	mu := &p.mu
	mu.Lock()
	// Creating the runtime context reads the deadline of its parent, and the
	// lock is released only after that. So the runtime context must exist
	// before the lock wait ends, and its deadline is at most released plus the
	// timeout.
	parent := &deadlineSignal{Context: context.Background(), called: make(chan struct{})}
	var released time.Time
	go func() {
		<-parent.called
		released = time.Now()
		mu.Unlock() // +checklocksignore=already unlocked: the test locked mu before it started this goroutine.
	}()
	ctx, unlock, err := lockRuntimeFor(mu, parent, unboundedRunscTimeout)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	deadline, ok := ctx.Deadline()
	if !ok || deadline.After(released.Add(unboundedRunscTimeout)) {
		t.Fatalf("runtime deadline = %v, want lock wait included", deadline)
	}
}

func pinnedTestProcess(t *testing.T, p *Init) (*exec.Cmd, *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	process := exec.Command("sleep", "infinity")
	process.ExtraFiles = []*os.File{w}
	if err := process.Start(); err != nil {
		r.Close()
		w.Close()
		t.Fatal(err)
	}
	w.Close()
	t.Cleanup(func() {
		_ = process.Process.Kill()
		_ = process.Wait()
		_ = r.Close()
		p.closeSandboxPidfd()
	})
	p.sandboxPidfd = testPidfd(t, process.Process.Pid)
	return process, r
}

// requireKilled checks that process was sent SIGKILL. It sends SIGTERM to
// process and waits for it. A process that was sent SIGKILL ends with SIGKILL
// whatever signal follows, so the wait does not depend on how long process
// runs on its own.
func requireKilled(t *testing.T, process *exec.Cmd) {
	t.Helper()
	_ = process.Process.Signal(unix.SIGTERM)
	_ = process.Wait()
	if status := process.ProcessState.Sys().(syscall.WaitStatus); !status.Signaled() || status.Signal() != unix.SIGKILL {
		t.Fatalf("process ended with %v, want SIGKILL", process.ProcessState)
	}
}

// requireLiveProcess checks that the process that holds the write end of r
// stays alive for a short time.
func requireLiveProcess(t *testing.T, r *os.File) {
	t.Helper()
	if err := r.SetReadDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	if _, err := r.Read(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("process lost its pipe (possibly a zombie): %v", err)
	}
	// A later read waits for the process to exit.
	if err := r.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
}

// TestSandboxKillAfterFuseWatchdog covers a kill with FUSE abort, after the
// FUSE watchdog stops the state query. If the shim's deadline ends an explicit
// SIGKILL --all, the shim kills the sandbox through its pidfd. The fake runsc
// logs each call, and the test checks that the intended calls ran. If a
// deadline ended the call first, the test tries again with all deadlines
// doubled.
func TestSandboxKillAfterFuseWatchdog(t *testing.T) {
	t.Parallel()
	// A child holds the output pipe of runsc state until after the time limit
	// of Kill, so the stopped query returns only after the deadline of Kill.
	// runsc logs the call only once the child runs.
	lateState := func(calls string, stopRunsc time.Duration) string {
		return fmt.Sprintf("sleep %.3f &\necho \"$*\" >> %s\nexec sleep infinity", (stopRunsc + 200*time.Millisecond).Seconds(), strconv.Quote(calls))
	}
	for _, tc := range []struct {
		name string
		// script returns the fake runsc. It appends its arguments to calls,
		// and stopRunsc is the time limit of Kill.
		script func(calls string, stopRunsc time.Duration) string
		signal unix.Signal
		all    bool
		// want is the runsc command that must run.
		want string
	}{
		// runsc never returns, so the shim aborts FUSE and runs runsc kill,
		// which the deadline stops.
		{
			name: "Wedged",
			script: func(calls string, _ time.Duration) string {
				return "echo \"$*\" >> " + strconv.Quote(calls) + "\n" + wedgedRunsc
			},
			signal: unix.SIGKILL,
			all:    true,
			want:   "kill",
		},
		{
			name:   "LateState",
			script: lateState,
			signal: unix.SIGKILL,
			all:    true,
			want:   "state",
		},
		// Without the end of Kill's deadline, this kill would report that the
		// process does not exist.
		{
			name:   "LateStateSIGTERM",
			script: lateState,
			signal: unix.SIGTERM,
			want:   "state",
		},
	} {
		for _, callerDeadline := range []bool{false, true} {
			name := tc.name + "/ShimDeadline"
			if callerDeadline {
				name = tc.name + "/CallerDeadline"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				// attempt runs Kill once and reports whether the wanted runsc
				// command ran.
				attempt := func(shift uint) bool {
					p := newRuntimeWedgedInit(t)
					p.timeouts.runsc = 400 * time.Millisecond << shift
					p.timeouts.fuseWatchdog = 100 * time.Millisecond << shift
					deadline := p.timeouts.runsc
					if callerDeadline {
						deadline = 300 * time.Millisecond << shift
					}
					calls := filepath.Join(t.TempDir(), "calls")
					p.runtime.Command = writeFakeRunsc(t, tc.script(calls, p.timeouts.runsc))
					p.Sandbox = true
					p.FuseAbort = true
					sandbox, pipe := pinnedTestProcess(t, p)
					neighbor := New("neighbor", nil, stdio.Stdio{})
					_, neighborPipe := pinnedTestProcess(t, neighbor)
					// Take start before the caller's deadline begins, so that a
					// return at the deadline is not measured as early.
					start := time.Now()
					ctx := context.Background()
					if callerDeadline {
						var cancel context.CancelFunc
						ctx, cancel = context.WithTimeout(ctx, deadline)
						defer cancel()
					}
					requireCause(t, p.Kill(ctx, uint32(tc.signal), tc.all), callerDeadline)
					if elapsed := time.Since(start); elapsed < deadline {
						t.Fatalf("Kill returned after %v, before its deadline of %v", elapsed, deadline)
					}
					if callerDeadline || !tc.all {
						requireLiveProcess(t, pipe)
					} else {
						requireKilled(t, sandbox)
					}
					requireLiveProcess(t, neighborPipe)
					log, err := os.ReadFile(calls)
					if err != nil && !errors.Is(err, os.ErrNotExist) {
						t.Fatal(err)
					}
					for _, line := range strings.Split(string(log), "\n") {
						if slices.Contains(strings.Fields(line), tc.want) {
							return true
						}
					}
					t.Logf("runsc %s did not run with deadlines scaled by %d; runsc calls:\n%s", tc.want, 1<<shift, log)
					return false
				}
				for shift := uint(0); !attempt(shift); shift++ {
					if shift+1 == maxAttempts {
						t.Fatalf("runsc %s did not run in %d attempts", tc.want, maxAttempts)
					}
				}
			})
		}
	}
}

// maxAttempts is the number of attempts of a test that tries again with longer
// deadlines when a deadline ends a call before the call reaches the step that
// the test checks. The deadlines of all attempts together must fit in the
// timeout of a small test.
const maxAttempts = 4

// causeTimeouts returns the timeouts of TestWedgedRunscCallsReturnCause. The
// FUSE watchdog expires after causeCallerDeadline, and the retry after it is
// stopped by the shim's deadline.
func causeTimeouts() timeouts {
	return timeouts{
		runsc:           time.Second,
		longRunsc:       time.Second,
		fuseWatchdog:    600 * time.Millisecond,
		fuseKill:        600 * time.Millisecond,
		fuseKillSIGKILL: 600 * time.Millisecond,
		fuseKillAll:     600 * time.Millisecond,
	}
}

// causeCallerDeadline is the caller deadline of
// TestWedgedRunscCallsReturnCause. It is shorter than each timeout of
// causeTimeouts.
const causeCallerDeadline = 300 * time.Millisecond

// scaled returns t with each timeout multiplied by 2^shift.
func (t timeouts) scaled(shift uint) timeouts {
	return timeouts{
		runsc:           t.runsc << shift,
		longRunsc:       t.longRunsc << shift,
		fuseWatchdog:    t.fuseWatchdog << shift,
		fuseKill:        t.fuseKill << shift,
		fuseKillSIGKILL: t.fuseKillSIGKILL << shift,
		fuseKillAll:     t.fuseKillAll << shift,
	}
}

// unboundedTimeouts returns timeouts that never end in a test.
func unboundedTimeouts() timeouts {
	return timeouts{
		runsc:           unboundedRunscTimeout,
		longRunsc:       unboundedRunscTimeout,
		fuseWatchdog:    unboundedRunscTimeout / 2,
		fuseKill:        unboundedRunscTimeout / 2,
		fuseKillSIGKILL: unboundedRunscTimeout / 2,
		fuseKillAll:     unboundedRunscTimeout / 2,
	}
}

// TestWedgedRunscCallsReturnCause checks that a runsc call that a deadline or
// a cancellation stops returns the cause: errRunscTimeout for the shim's
// deadline, context.DeadlineExceeded for a shorter caller deadline, and the
// cause of a caller cancellation. The fake runsc writes a marker, and the
// caller cancels only once it exists. A deadline can end a call before runsc
// starts, for example while the call waits for the lock. If the marker does not
// exist after such a call, the test tries again with all deadlines doubled.
func TestWedgedRunscCallsReturnCause(t *testing.T) {
	t.Parallel()
	created := func(_ *testing.T, p *Init) {
		p.Sandbox = true
		p.initState = &createdState{p: p}
	}
	stopped := func(_ *testing.T, p *Init) {
		p.initState = &stoppedState{process: p}
	}
	newExec := func(t *testing.T, p *Init) *execProcess {
		p.Monitor = testProcessMonitor{}
		e := &execProcess{parent: p, path: t.TempDir(), id: "exec", internalPid: 1, waitBlock: make(chan struct{})}
		e.execState = &execCreatedState{p: e}
		t.Cleanup(func() { _ = e.delete(context.Background()) })
		return e
	}
	status := func(_ *testing.T, ctx context.Context, p *Init) error {
		_, err := p.Status(ctx)
		return err
	}
	kill := func(_ *testing.T, ctx context.Context, p *Init) error {
		return p.Kill(ctx, uint32(unix.SIGTERM), false)
	}
	deleteInit := func(_ *testing.T, ctx context.Context, p *Init) error { return p.Delete(ctx) }
	for _, tc := range []struct {
		name      string
		fuseAbort bool
		// callerOnly is set when the FUSE watchdog decides the result unless
		// the caller stops the call first.
		callerOnly bool
		// onlyDelete is set when runsc kill must succeed, and only runsc
		// delete hangs.
		onlyDelete bool
		// watchdogOnly is set when the shim's deadline never ends, so that
		// only the FUSE watchdog can stop the call.
		watchdogOnly bool
		setup        func(*testing.T, *Init)
		call         func(*testing.T, context.Context, *Init) error
	}{
		{
			name: "Create",
			setup: func(t *testing.T, p *Init) {
				p.Bundle = t.TempDir()
				t.Cleanup(p.closeIO)
			},
			call: func(_ *testing.T, ctx context.Context, p *Init) error {
				return p.Create(ctx, &CreateConfig{ID: p.id, Bundle: p.Bundle})
			},
		},
		{
			name:  "Start",
			setup: created,
			call:  func(_ *testing.T, ctx context.Context, p *Init) error { return p.Start(ctx) },
		},
		{
			name:  "Restore",
			setup: created,
			call: func(t *testing.T, ctx context.Context, p *Init) error {
				return p.Restore(ctx, &extension.RestoreConfig{ImagePath: t.TempDir()})
			},
		},
		{
			name: "Checkpoint",
			call: func(_ *testing.T, ctx context.Context, p *Init) error {
				return p.CheckpointSandbox(ctx, &runsccmd.CheckpointOpts{})
			},
		},
		{
			name: "RuntimeCall",
			call: func(_ *testing.T, ctx context.Context, p *Init) error {
				return p.RuntimeCall(ctx, func(ctx context.Context, r *runsccmd.Runsc) error {
					_, err := r.State(ctx, p.id)
					return err
				})
			},
		},
		{
			name: "Stats",
			call: func(_ *testing.T, ctx context.Context, p *Init) error {
				_, err := p.Stats(ctx, p.id)
				return err
			},
		},
		{
			name: "Update",
			call: func(_ *testing.T, ctx context.Context, p *Init) error {
				return p.Update(ctx, &types.Any{Value: []byte(`{}`)})
			},
		},
		{name: "Status", call: status},
		// The shim's deadline stops the state query that follows the FUSE
		// abort.
		{name: "StatusWithFuseAbort", fuseAbort: true, call: status},
		// The FUSE watchdog stops the state query that follows the FUSE
		// abort. Without it, the query never returns.
		{name: "StatusWithFuseAbortWatchdog", fuseAbort: true, watchdogOnly: true, call: status},
		{name: "Kill", call: kill},
		// After the FUSE watchdog, Kill reports that the process does not
		// exist.
		{name: "KillWithFuseAbort", fuseAbort: true, callerOnly: true, call: kill},
		{name: "Delete", onlyDelete: true, setup: stopped, call: deleteInit},
		// The shim's deadline stops the runsc delete that follows the FUSE
		// abort.
		{name: "DeleteWithFuseAbort", fuseAbort: true, onlyDelete: true, setup: stopped, call: deleteInit},
		{
			name: "ExecStart",
			call: func(t *testing.T, ctx context.Context, p *Init) error { return newExec(t, p).Start(ctx) },
		},
		{
			name: "ExecKill",
			call: func(t *testing.T, ctx context.Context, p *Init) error {
				return newExec(t, p).Kill(ctx, uint32(unix.SIGKILL), false)
			},
		},
	} {
		for _, mode := range []string{"ShimDeadline", "CallerDeadline", "CallerCancel"} {
			if tc.callerOnly && mode == "ShimDeadline" || tc.watchdogOnly && mode != "ShimDeadline" {
				continue
			}
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				t.Parallel()
				// attempt runs the call once and reports whether runsc started.
				attempt := func(shift uint) bool {
					p := newRuntimeWedgedInit(t)
					switch {
					case mode == "CallerCancel":
						// Only the cancellation ends the call.
						p.timeouts = unboundedTimeouts()
					case tc.watchdogOnly:
						p.timeouts = causeTimeouts().scaled(shift)
						p.timeouts.runsc = unboundedRunscTimeout
					default:
						p.timeouts = causeTimeouts().scaled(shift)
					}
					p.Platform = fakePlatform{}
					p.FuseAbort = tc.fuseAbort
					// An error that runsc logged before must not replace the
					// cause.
					p.runtime.Log = filepath.Join(t.TempDir(), "log.json")
					if err := os.WriteFile(p.runtime.Log, []byte(`{"level":"error","msg":"earlier failure"}`), 0o600); err != nil {
						t.Fatal(err)
					}
					marker := filepath.Join(t.TempDir(), "runsc-started")
					if tc.onlyDelete {
						p.runtime.Command = writeFakeRunsc(t, deleteHangsRunsc(marker))
					} else {
						p.runtime.Command = writeFakeRunsc(t, "echo started >> "+strconv.Quote(marker)+"\n"+wedgedRunsc)
					}
					if tc.setup != nil {
						tc.setup(t, p)
					}
					ctx := context.Background()
					canceled := fmt.Errorf("caller canceled: %w", context.Canceled)
					switch mode {
					case "CallerDeadline":
						var cancel context.CancelFunc
						ctx, cancel = context.WithTimeout(ctx, causeCallerDeadline<<shift)
						defer cancel()
					case "CallerCancel":
						var cancel context.CancelCauseFunc
						ctx, cancel = context.WithCancelCause(ctx)
						defer cancel(nil)
						cancelOnFile(t, marker, func() { cancel(canceled) })
					}
					err := tc.call(t, ctx, p)
					if mode == "CallerCancel" {
						if !errors.Is(err, canceled) {
							t.Fatalf("error = %v, want %v", err, canceled)
						}
					} else {
						requireCause(t, err, mode == "CallerDeadline")
					}
					_, err = os.Stat(marker)
					return err == nil
				}
				for shift := uint(0); !attempt(shift); shift++ {
					t.Logf("runsc did not start with deadlines scaled by %d", 1<<shift)
					if shift+1 == maxAttempts {
						t.Fatalf("runsc did not start in %d attempts", maxAttempts)
					}
				}
			})
		}
	}
}

// TestRunscFailureWithLiveContext checks that a runsc failure before any
// deadline is not reported as a deadline.
func TestRunscFailureWithLiveContext(t *testing.T) {
	t.Parallel()
	execKill := func(t *testing.T, ctx context.Context, p *Init) error {
		e := &execProcess{parent: p, path: t.TempDir(), id: "exec", internalPid: 1, waitBlock: make(chan struct{})}
		e.execState = &execRunningState{p: e}
		return e.Kill(ctx, uint32(unix.SIGKILL), false)
	}
	for _, tc := range []struct {
		name string
		// script is the fake runsc. The default fails without output.
		script   string
		call     func(*testing.T, context.Context, *Init) error
		notFound bool
	}{
		// containerd ignores only ErrNotFound from the kill of an exec, and
		// runsc reports a process that is gone in several ways, such as
		// these.
		{name: "ExecKill", call: execKill, notFound: true},
		{
			name:     "ExecKillStoppedContainer",
			script:   "echo 'cannot signal a process inside container \"test\" in state stopped' >&2\nexit 1",
			call:     execKill,
			notFound: true,
		},
		{
			name: "RuntimeCall",
			call: func(_ *testing.T, ctx context.Context, p *Init) error {
				return p.RuntimeCall(ctx, func(ctx context.Context, r *runsccmd.Runsc) error {
					_, err := r.State(ctx, p.id)
					return err
				})
			},
		},
		{
			name: "Stats",
			call: func(_ *testing.T, ctx context.Context, p *Init) error {
				_, err := p.Stats(ctx, p.id)
				return err
			},
		},
		{
			name: "Update",
			call: func(_ *testing.T, ctx context.Context, p *Init) error {
				return p.Update(ctx, &types.Any{Value: []byte(`{}`)})
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := newRuntimeWedgedInit(t)
			p.timeouts.runsc = unboundedRunscTimeout
			script := tc.script
			if script == "" {
				script = "exit 1"
			}
			p.runtime.Command = writeFakeRunsc(t, script)
			err := tc.call(t, context.Background(), p)
			if err == nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				t.Fatalf("error = %v, want a runsc failure", err)
			}
			if errors.Is(err, errdefs.ErrNotFound) != tc.notFound {
				t.Fatalf("error = %v, want errdefs.ErrNotFound: %t", err, tc.notFound)
			}
		})
	}
}

// TestSandboxExitClosesDeadPidfd does not run in parallel: it checks that a
// descriptor number is closed, and a parallel test can reuse the number.
func TestSandboxExitClosesDeadPidfd(t *testing.T) {
	p := newRuntimeWedgedInit(t)
	p.Sandbox = true
	p.Platform = fakePlatform{}
	sandbox, _ := pinnedTestProcess(t, p)
	neighbor := New("neighbor", nil, stdio.Stdio{})
	_, neighborPipe := pinnedTestProcess(t, neighbor)
	fd := p.sandboxPidfd
	if err := sandbox.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = sandbox.Wait()
	p.SetExited(0)
	p.SetExited(0)
	if p.sandboxPidfd != -1 {
		t.Fatal("terminal exit retained its pidfd")
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatalf("pidfd after exit: %v, want closed descriptor", err)
	}
	requireLiveProcess(t, neighborPipe)
}

// TestPidfdNotOpen checks a sandbox pidfd number that is not open. It uses the
// soft limit on open files as the number, which no open file can have while
// the limit holds. The test does not check that the shim does not close the
// number.
func TestPidfdNotOpen(t *testing.T) {
	t.Parallel()
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	if limit.Cur > math.MaxInt32 {
		t.Skipf("open file limit %d is too large for a descriptor number", limit.Cur)
	}
	fd := int(limit.Cur)
	if exited, err := pidfdExited(fd); !errors.Is(err, errPidfdNotOpen) {
		t.Fatalf("pidfdExited(%d) = %t, %v, want %v", fd, exited, err, errPidfdNotOpen)
	}
	p := New("test", nil, stdio.Stdio{})
	p.sandboxPidfd = fd
	p.closeExitedSandboxPidfd()
	if p.sandboxPidfd != -1 {
		t.Fatalf("sandbox pidfd = %d after poll reported a descriptor that is not open, want -1", p.sandboxPidfd)
	}
}

func TestInitExitRetainsLiveSandboxForExplicitDelete(t *testing.T) {
	t.Parallel()
	for _, status := range []int{0, InternalErrorCode} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			t.Parallel()
			p := newRuntimeWedgedInit(t)
			p.Sandbox = true
			p.Platform = fakePlatform{}
			sandbox, pipe := pinnedTestProcess(t, p)
			neighbor := New("neighbor", nil, stdio.Stdio{})
			_, neighborPipe := pinnedTestProcess(t, neighbor)
			p.SetExited(status)
			requireLiveProcess(t, pipe)
			if p.sandboxPidfd < 0 {
				t.Fatal("init exit discarded the still-live sandbox process handle")
			}
			if err := p.Delete(context.Background()); err == nil {
				t.Fatal("Delete succeeded against a wedged runtime")
			}
			requireKilled(t, sandbox)
			if p.sandboxPidfd != -1 {
				t.Fatal("successful sandbox termination retained its pidfd")
			}
			requireLiveProcess(t, neighborPipe)
		})
	}
}

func TestOnlyExplicitSandboxTeardownEscalates(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name           string
		sandbox        bool
		locked         bool
		signal         uint32
		all            bool
		operation      string
		callerTimeout  bool
		callerCanceled bool
		withoutPidfd   bool
		fuseAbort      bool
		kill           bool
	}{
		{name: "ExplicitKill", sandbox: true, signal: uint32(unix.SIGKILL), all: true, operation: "Kill", kill: true},
		{name: "ExplicitKillBehindLock", sandbox: true, locked: true, signal: uint32(unix.SIGKILL), all: true, operation: "Kill"},
		{name: "ExplicitKillWithFuseAbort", sandbox: true, fuseAbort: true, signal: uint32(unix.SIGKILL), all: true, operation: "Kill", kill: true},
		{name: "SIGTERM", sandbox: true, signal: uint32(unix.SIGTERM), all: true, operation: "Kill"},
		{name: "WithoutAll", sandbox: true, signal: uint32(unix.SIGKILL), operation: "Kill"},
		{name: "Workload", signal: uint32(unix.SIGKILL), all: true, operation: "Kill"},
		{name: "CallerDeadline", sandbox: true, signal: uint32(unix.SIGKILL), all: true, operation: "Kill", callerTimeout: true},
		{name: "CallerDeadlineBehindLock", sandbox: true, locked: true, signal: uint32(unix.SIGKILL), all: true, operation: "Kill", callerTimeout: true},
		{name: "CanceledCaller", sandbox: true, signal: uint32(unix.SIGKILL), all: true, operation: "Kill", callerCanceled: true},
		{name: "WithoutPidfd", sandbox: true, signal: uint32(unix.SIGKILL), all: true, operation: "Kill", withoutPidfd: true},
		{name: "AutomaticKillAll", sandbox: true, operation: "KillAll"},
		{name: "Delete", sandbox: true, operation: "Delete", kill: true},
		{name: "DeleteBehindLock", sandbox: true, locked: true, operation: "Delete"},
		{name: "DeleteWithFuseAbort", sandbox: true, fuseAbort: true, operation: "Delete", kill: true},
		{name: "WorkloadDelete", operation: "Delete"},
		{name: "CallerDeadlineDelete", sandbox: true, operation: "Delete", callerTimeout: true},
		{name: "CanceledCallerDelete", sandbox: true, operation: "Delete", callerCanceled: true},
		{name: "DeleteWithoutPidfd", sandbox: true, operation: "Delete", withoutPidfd: true},
		{name: "Stats", sandbox: true, operation: "Stats"},
		{name: "Status", sandbox: true, operation: "Status"},
		{name: "Checkpoint", sandbox: true, operation: "Checkpoint"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := newRuntimeWedgedInit(t)
			p.Sandbox = tc.sandbox
			p.FuseAbort = tc.fuseAbort
			sandbox, pipe := pinnedTestProcess(t, p)
			neighbor := New("neighbor", nil, stdio.Stdio{})
			neighborProcess, neighborPipe := pinnedTestProcess(t, neighbor)
			if tc.withoutPidfd {
				p.closeSandboxPidfd()
				p.pid = neighborProcess.Process.Pid
			}
			if tc.locked {
				p.mu.Lock()
				defer p.mu.Unlock()
			}
			ctx := context.Background()
			if tc.callerTimeout {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 25*time.Millisecond)
				defer cancel()
			}
			if tc.callerCanceled {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			var err error
			switch tc.operation {
			case "Kill":
				err = p.Kill(ctx, tc.signal, tc.all)
			case "KillAll":
				p.KillAll(ctx)
			case "Delete":
				p.initState = &stoppedState{process: p}
				err = p.Delete(ctx)
			case "Stats":
				_, err = p.Stats(ctx, p.id)
			case "Status":
				_, err = p.Status(ctx)
			case "Checkpoint":
				err = p.CheckpointSandbox(ctx, &runsccmd.CheckpointOpts{})
			}
			if tc.operation != "KillAll" && err == nil {
				t.Fatal("operation succeeded against a wedged runtime")
			}
			if tc.kill {
				requireKilled(t, sandbox)
			} else {
				requireLiveProcess(t, pipe)
			}
			requireLiveProcess(t, neighborPipe)
		})
	}
}

func TestDeleteBoundsBlockedUnmountAndReusesWorker(t *testing.T) {
	t.Parallel()
	p := newRuntimeWedgedInit(t)
	p.Rootfs = t.TempDir()
	p.initState = &stoppedState{process: p}
	p.runtime.Command = writeFakeRunsc(t, "exit 0")
	// Each Delete ends with the shim deadline's cause once it waits for the
	// blocked unmount: the first one when the unmount starts, and the second
	// one when it starts to wait for the unmount that the first one started.
	p.timeouts.runsc = unboundedRunscTimeout
	var (
		mu      sync.Mutex
		timeOut = func() {}
	)
	timeOutDelete := func() {
		mu.Lock()
		defer mu.Unlock()
		timeOut()
	}
	release, finished := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	var finishOnce sync.Once
	p.unmountRootfs = func(path string, flags int) error {
		calls.Add(1)
		defer finishOnce.Do(func() { close(finished) })
		if path != p.Rootfs || flags != 0 {
			return fmt.Errorf("unmount(%q, %d), want (%q, 0)", path, flags, p.Rootfs)
		}
		timeOutDelete()
		<-release
		return nil
	}
	p.rootfsCleanup.Joined = timeOutDelete
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(func() { unblock(); <-finished })
	for range 2 {
		ctx, cancel := context.WithCancelCause(context.Background())
		mu.Lock()
		timeOut = func() { cancel(errRunscTimeout) }
		mu.Unlock()
		err := p.Delete(ctx)
		cancel(nil)
		if !errors.Is(err, errRunscTimeout) {
			t.Fatalf("Delete error = %v, want bounded unmount failure", err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("Delete retries started %d blocked workers, want one", calls.Load())
	}
	unblock()
	<-finished
	p.rootfsCleanup.Joined = nil
	if err := p.Delete(context.Background()); err != nil {
		t.Fatalf("Delete retry after unmount recovery: %v", err)
	}
}

func TestTeardownDoesNotInterruptCheckpoint(t *testing.T) {
	t.Parallel()
	p := newRuntimeWedgedInit(t)
	// The checkpoint must succeed, and only the teardown calls behind it time
	// out.
	p.timeouts.runsc = 100 * time.Millisecond
	p.timeouts.longRunsc = unboundedRunscTimeout
	p.Sandbox = true
	_, pipe := pinnedTestProcess(t, p)
	dir := t.TempDir()
	marker := filepath.Join(dir, "checkpoint-started")
	release := filepath.Join(dir, "checkpoint-release")
	// The checkpoint lasts until the test releases it, after both teardown
	// calls.
	p.runtime.Command = writeFakeRunsc(t, "echo started > "+strconv.Quote(marker)+"\nwhile [ ! -e "+strconv.Quote(release)+" ]; do sleep 0.01; done")
	done := make(chan error, 1)
	go func() { done <- p.CheckpointSandbox(context.Background(), &runsccmd.CheckpointOpts{}) }()
	t.Cleanup(func() {
		if err := os.WriteFile(release, nil, 0o600); err != nil {
			t.Error(err)
		}
		if err := <-done; err != nil {
			t.Errorf("checkpoint failed: %v", err)
		}
	})
	waitForFile(marker)
	for _, call := range []func() error{
		func() error { return p.Delete(context.Background()) },
		func() error { return p.Kill(context.Background(), uint32(unix.SIGKILL), true) },
	} {
		if err := call(); !errors.Is(err, errRunscTimeout) {
			t.Fatalf("contended teardown error = %v, want shim timeout", err)
		}
		requireLiveProcess(t, pipe)
	}
}

type outputTestIO struct {
	runc.IO
	output io.ReadCloser
}

func (p *outputTestIO) Stdout() io.ReadCloser { return p.output }
func (*outputTestIO) Stderr() io.ReadCloser   { return io.NopCloser(strings.NewReader("")) }
func (p *outputTestIO) Close() error          { return p.output.Close() }

func TestDeleteClosesBlockedOutputPipe(t *testing.T) {
	t.Parallel()
	p := newRuntimeWedgedInit(t)
	p.Sandbox = true
	p.initState = &stoppedState{process: p}
	_, sandboxPipe := pinnedTestProcess(t, p)
	dir := t.TempDir()
	p.runtime.Command = writeFakeRunsc(t, "exit 0")
	path := filepath.Join(dir, "stdout")
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	p.io = &outputTestIO{output: io.NopCloser(strings.NewReader(strings.Repeat("x", 1<<20)))}
	t.Cleanup(func() {
		p.closeIO()
		_ = reader.SetReadDeadline(time.Now().Add(time.Second))
		_, _ = io.Copy(io.Discard, reader)
		_ = reader.Close()
	})
	if err := copyPipes(context.Background(), p.io, "", path, os.DevNull, &p.wg, &p.closers); err != nil {
		t.Fatal(err)
	}
	for {
		queued, err := unix.IoctlGetInt(int(reader.Fd()), unix.TIOCINQ)
		if err != nil {
			t.Fatal(err)
		}
		if queued > 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if err := p.Delete(timeOutIOWait(t, p)); !errors.Is(err, errRunscTimeout) {
		t.Fatalf("blocked pipe Delete = %v, want timeout", err)
	}
	requireLiveProcess(t, sandboxPipe)
	// A timed-out deletion closes the output, so that the copy ends.
	<-p.ioDone
	p.ioWaitStarted = nil
	if err := p.Delete(context.Background()); err != nil {
		t.Fatalf("Delete retry after closing output: %v", err)
	}
}

// TestFailedDeleteRetainsOnlyLivePidfd does not run in parallel: it checks
// that a descriptor number is closed, and a parallel test can reuse the
// number.
func TestFailedDeleteRetainsOnlyLivePidfd(t *testing.T) {
	for _, exited := range []bool{false, true} {
		t.Run(strconv.FormatBool(exited), func(t *testing.T) {
			p := newRuntimeWedgedInit(t)
			p.Sandbox = true
			p.initState = &stoppedState{process: p}
			sandbox, pipe := pinnedTestProcess(t, p)
			fd := p.sandboxPidfd
			if exited {
				_ = sandbox.Process.Kill()
				_ = sandbox.Wait()
			}
			// The failed runsc kill and runsc delete must return, so only the
			// wedged retry has a deadline.
			p.timeouts.runsc = unboundedRunscTimeout
			p.runtime.Command = writeFakeRunsc(t, "exit 1")
			if err := p.Delete(context.Background()); err == nil {
				t.Fatal("failed runtime delete reported success")
			}
			if exited {
				if p.sandboxPidfd != -1 {
					t.Fatal("failed delete retained an exited sandbox descriptor")
				}
				if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
					t.Fatalf("exited pidfd is not closed: %v", err)
				}
			} else {
				if p.sandboxPidfd != fd {
					t.Fatal("failed delete discarded the live sandbox identity")
				}
				requireLiveProcess(t, pipe)
				p.timeouts.runsc = testTimeouts().runsc
				p.runtime.Command = writeFakeRunsc(t, wedgedRunsc)
				if err := p.Delete(context.Background()); !errors.Is(err, errRunscTimeout) {
					t.Fatalf("wedged retry error = %v", err)
				}
				requireKilled(t, sandbox)
			}
		})
	}
}

func TestDeleteTimeoutAfterSuccessfulKill(t *testing.T) {
	t.Parallel()
	for _, sandboxTask := range []bool{true, false} {
		t.Run(fmt.Sprintf("Sandbox=%t", sandboxTask), func(t *testing.T) {
			t.Parallel()
			p := newRuntimeWedgedInit(t)
			// Delete's runsc kill and runsc delete share one deadline, so the
			// shim deadline cannot end only runsc delete. Instead, ctx ends with
			// the shim deadline's cause once runsc delete starts.
			p.timeouts.runsc = unboundedRunscTimeout
			p.initState = &stoppedState{process: p}
			p.Sandbox = sandboxTask
			sandbox := exec.Command("sleep", "infinity")
			if err := sandbox.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = sandbox.Process.Kill(); _ = sandbox.Wait() })
			p.sandboxPidfd = testPidfd(t, sandbox.Process.Pid)
			t.Cleanup(p.closeSandboxPidfd)
			neighbor := exec.Command("sleep", "infinity")
			if err := neighbor.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = neighbor.Process.Kill(); _ = neighbor.Wait() })
			marker := filepath.Join(t.TempDir(), "delete-reached")
			p.runtime.Command = writeFakeRunsc(t, deleteHangsRunsc(marker))
			ctx, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)
			cancelOnFile(t, marker, func() { cancel(errRunscTimeout) })
			if err := p.Delete(ctx); err == nil {
				t.Fatal("Delete succeeded against wedged delete command")
			}
			if _, err := os.Stat(marker); err != nil {
				t.Fatalf("successful kill never reached Delete: %v", err)
			}
			if sandboxTask {
				requireKilled(t, sandbox)
			} else if err := sandbox.Process.Signal(unix.Signal(0)); err != nil {
				t.Fatalf("workload Delete killed sandbox: %v", err)
			}
			if err := neighbor.Process.Signal(unix.Signal(0)); err != nil {
				t.Fatalf("neighbor was affected: %v", err)
			}
		})
	}
}
