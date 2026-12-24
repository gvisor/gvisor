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
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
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
		if err := p.RuntimeCall(t.Context(), func(context.Context, *runsccmd.Runsc) error { return nil }); err != nil {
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

// runtimeHelperEnv is set to 1 for the children of the test binary, so that the
// test binary acts as a helper when a test runs it as runsc. See init.
const runtimeHelperEnv = "GVISOR_SHIM_TEST_RUNTIME_HELPER"

func TestMain(m *testing.M) {
	if err := os.Setenv(runtimeHelperEnv, "1"); err != nil {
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
	timeouts := defaultTimeouts()
	for field, limit := range map[string]time.Duration{
		"fuseWatchdog":    timeouts.fuseWatchdog,
		"fuseKill":        timeouts.fuseKill,
		"fuseKillSIGKILL": timeouts.fuseKillSIGKILL,
		"fuseKillAll":     timeouts.fuseKillAll,
	} {
		if limit <= 0 || limit >= timeouts.runsc {
			t.Errorf("%s %v is not in (0, runsc %v)", field, limit, timeouts.runsc)
		}
	}
}

// timeOutIOWait returns a context for a Delete call whose IO wait must time
// out. It ends with the shim deadline's cause after the first runsc command,
// which is runsc kill, has succeeded. Delete's runsc kill shares the shim's
// deadline, so a real deadline cannot end only the IO wait.
func timeOutIOWait(t *testing.T, p *Init) context.Context {
	p.timeouts.runsc = unboundedRunscTimeout
	pidFile := filepath.Join(t.TempDir(), "pid")
	p.runtime.Command = writeFakeRunsc(t, fmt.Sprintf("echo $$ > %q.tmp\nmv %q.tmp %q", pidFile, pidFile, pidFile))
	ctx, cancel := context.WithCancelCause(t.Context())
	cancelOnFile(t, pidFile, func() {
		data, err := os.ReadFile(pidFile)
		if err != nil {
			t.Error(err)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err != nil {
			t.Error(err)
		}
		// The end of ctx cannot kill a process that was reaped.
		for err == nil {
			time.Sleep(time.Millisecond)
			err = unix.Kill(pid, 0)
		}
		cancel(errRunscTimeout)
	})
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

// wedgedRunsc is a fake runsc script that says that the container does not
// exist, but never returns. The shim must not act on the output of a command
// that it killed.
const wedgedRunsc = "echo 'loading container: file does not exist' >&2\nexec >/dev/null 2>&1\nexec sleep infinity"

// hangingRunsc returns a fake runsc script that appends a line to marker and
// never returns for command, and prints a running state for other commands.
func hangingRunsc(command, marker string) string {
	return fmt.Sprintf(`for arg do
if [ "$arg" = %s ]; then
echo started >> %q
%s
fi
done
echo '{"status":"running"}'`, command, marker, wedgedRunsc)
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

// timeOutRunsc makes script the runsc of p, and returns a context that ends with
// the cause of the shim's deadline once runsc runs. With a short deadline,
// the context could end before that.
func timeOutRunsc(t *testing.T, p *Init, script string) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancelCause(t.Context())
	endWhileRunscRuns(t, p, script, func() { cancel(errRunscTimeout) })
	return ctx
}

// endWhileRunscRuns makes script the runsc of p, and calls cancel once runsc
// runs.
func endWhileRunscRuns(t *testing.T, p *Init, script string, cancel func()) {
	t.Helper()
	p.timeouts.runsc = unboundedRunscTimeout
	marker := filepath.Join(t.TempDir(), "runsc-started")
	p.runtime.Command = writeFakeRunsc(t, "echo started > "+strconv.Quote(marker)+"\n"+script)
	cancelOnFile(t, marker, cancel)
}

// endedInState is the state of a running process whose State method ends the
// context, so that the context ends between two runsc commands.
type endedInState struct {
	runningState
	cancel context.CancelCauseFunc
}

func (s *endedInState) State(context.Context) (string, error) {
	s.cancel(errRunscTimeout)
	return "running", nil
}

// newRuntimeWedgedInit returns a running Init with test timeouts whose runsc
// never returns.
func newRuntimeWedgedInit(t *testing.T) *Init {
	t.Helper()
	p := New("test", &runsccmd.Runsc{Command: writeFakeRunsc(t, wedgedRunsc), Root: t.TempDir()}, stdio.Stdio{})
	p.timeouts = testTimeouts()
	p.unmountRootfs = func(string, int) error { return nil }
	p.abortContainerFuse = func(string, string, string) error { return nil }
	p.initState = &runningState{p: p}
	return p
}

func init() {
	if os.Getenv(runtimeHelperEnv) == "1" {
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

// TestFuseAbortUnblocksRunsc checks that a runsc call that a FUSE request
// blocks returns its own result after the shim aborts the FUSE connections. The
// fake runsc blocks until the abort, and no other time limit ends.
func TestFuseAbortUnblocksRunsc(t *testing.T) {
	t.Parallel()
	const running = "echo '{\"status\":\"running\"}'"
	status := func(want string) func(context.Context, *Init) error {
		return func(ctx context.Context, p *Init) error {
			got, err := p.Status(ctx)
			if err == nil && got != want {
				return fmt.Errorf("Status = %q, want %q", got, want)
			}
			return err
		}
	}
	for _, tc := range []struct {
		name string
		// blocked is the runsc command that blocks until the abort, and result
		// is the script that it runs then. Other commands print a running
		// state.
		blocked string
		result  string
		call    func(context.Context, *Init) error
		wantErr string
	}{
		{name: "StatusRunning", blocked: "state", result: running, call: status(statusRunning)},
		{name: "StatusStopped", blocked: "state", result: "echo 'loading container: file does not exist' >&2; exit 1", call: status(statusStopped)},
		{
			name:    "StatusError",
			blocked: "state",
			result:  "echo 'unexpected state failure' >&2; exit 1",
			call:    status(""),
			wantErr: "unexpected state failure",
		},
		{
			name:    "RuntimeState",
			blocked: "state",
			result:  running,
			call: func(ctx context.Context, p *Init) error {
				runtime := *p.runtime
				runtime.Debug = true
				return p.RuntimeState(ctx, &runtime)
			},
		},
		{
			name:    "Kill",
			blocked: "kill",
			result:  "exit 0",
			call:    func(ctx context.Context, p *Init) error { return p.Kill(ctx, uint32(unix.SIGTERM), false) },
		},
		{
			name:    "KillBlockedState",
			blocked: "state",
			result:  running,
			call:    func(ctx context.Context, p *Init) error { return p.Kill(ctx, uint32(unix.SIGTERM), false) },
		},
		{
			name:    "Delete",
			blocked: "delete",
			result:  "exit 0",
			call: func(ctx context.Context, p *Init) error {
				p.initState = &stoppedState{process: p}
				return p.Delete(ctx)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := newRuntimeWedgedInit(t)
			p.timeouts.runsc = unboundedRunscTimeout
			p.FuseAbort = true
			dir := t.TempDir()
			aborted := filepath.Join(dir, "aborted")
			calls := filepath.Join(dir, "calls")
			p.abortContainerFuse = func(string, string, string) error {
				return os.WriteFile(aborted, nil, 0o600)
			}
			p.runtime.Command = writeFakeRunsc(t, fmt.Sprintf(`for arg do
if [ "$arg" = %s ]; then
echo call >> %q
while [ ! -e %q ]; do sleep 0.01; done
%s
exit
fi
done
%s`, tc.blocked, calls, aborted, tc.result, running))
			err := tc.call(t.Context(), p)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want one that contains %q", err, tc.wantErr)
			}
			got, err := os.ReadFile(calls)
			if err != nil {
				t.Fatal(err)
			}
			if want := "call\n"; string(got) != want {
				t.Fatalf("runsc %s calls = %q, want %q", tc.blocked, got, want)
			}
		})
	}
}

// TestFuseAbortTimer checks when a runsc call that takes 1 minute aborts the FUSE
// connections. The clock is fake.
func TestFuseAbortTimer(t *testing.T) {
	const watchdog = time.Second
	for _, tc := range []struct {
		name string
		// canceled and returned are set if, before the watchdog fires, ctx
		// ends or the call returns.
		canceled, returned bool
		wantAborts         int
	}{
		{name: "Blocked", wantAborts: 1},
		{name: "Canceled", canceled: true},
		{name: "Returned", returned: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := New("test", nil, stdio.Stdio{})
				p.FuseAbort = true
				aborts := 0
				p.abortContainerFuse = func(string, string, string) error {
					aborts++
					return nil
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				disarm := p.abortFuseAfter(ctx, watchdog, "state")
				time.Sleep(watchdog / 2)
				if tc.canceled {
					cancel()
				}
				if tc.returned {
					start := time.Now()
					disarm()
					if waited := time.Since(start); waited != 0 {
						t.Errorf("the returned function waited for %v", waited)
					}
				}
				time.Sleep(time.Minute)
				if !tc.returned {
					disarm()
				}
				if aborts != tc.wantAborts {
					t.Errorf("FUSE aborts = %d, want %d", aborts, tc.wantAborts)
				}
			})
		})
	}
}

// TestFuseAbortTimerAfterCancel checks that a call whose context has already
// ended aborts no FUSE connections, even if the watchdog has no time left.
func TestFuseAbortTimerAfterCancel(t *testing.T) {
	t.Parallel()
	p := New("test", nil, stdio.Stdio{})
	p.FuseAbort = true
	var aborts atomic.Int32
	p.abortContainerFuse = func(string, string, string) error {
		aborts.Add(1)
		return nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	// A choice at random between the two ends would abort in some of the calls.
	for range 100 {
		p.abortFuseAfter(ctx, 0, "state")()
	}
	if got := aborts.Load(); got != 0 {
		t.Errorf("FUSE aborts = %d, want 0", got)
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

// TestDeleteReturnsAllErrors checks the error of Delete if the unmount of the
// rootfs fails, and runsc kill and runsc delete fail too or do not find the
// container.
func TestDeleteReturnsAllErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		runsc         string
		wantExitError bool
		// wantTexts are the texts that the error contains.
		wantTexts []string
	}{
		{
			name: "RunscFails",
			runsc: `for arg do
case $arg in
kill|delete) echo "$arg failed" >&2; exit 1;;
esac
done`,
			wantExitError: true,
			wantTexts:     []string{"kill failed", "delete failed"},
		},
		{name: "ContainerNotFound", runsc: "echo 'loading container: file does not exist' >&2; exit 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := newRuntimeWedgedInit(t)
			p.initState = &stoppedState{process: p}
			p.timeouts.runsc = unboundedRunscTimeout
			p.runtime.Command = writeFakeRunsc(t, tc.runsc)
			p.unmountRootfs = func(string, int) error { return unix.EBUSY }
			err := p.Delete(t.Context())
			if !errors.Is(err, unix.EBUSY) {
				t.Errorf("Delete = %v, want an error that wraps %v", err, unix.EBUSY)
			}
			if _, ok := errors.AsType[*runsccmd.ExitError](err); ok != tc.wantExitError {
				t.Errorf("Delete = %v, wraps an ExitError: %t, want %t", err, ok, tc.wantExitError)
			}
			for _, text := range tc.wantTexts {
				if !strings.Contains(err.Error(), text) {
					t.Errorf("Delete = %v, want an error that contains %q", err, text)
				}
			}
		})
	}
}

func TestInitDeleteBoundsIOWaitAndCanRetry(t *testing.T) {
	t.Parallel()
	p := newRuntimeWedgedInit(t)
	p.Sandbox = true
	_, pipe := pinnedTestProcess(t, p)
	p.initState = &stoppedState{process: p}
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

// TestRuntimeDeadlineIncludesLockWait checks that the time limit of a runsc call
// also covers the wait for the lock. The clock is fake.
func TestRuntimeDeadlineIncludesLockWait(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const limit = time.Second
		var mu runtimeMutex
		mu.Lock()
		start := time.Now()
		time.AfterFunc(limit/2, mu.Unlock)
		ctx, unlock, err := lockRuntimeFor(&mu, t.Context(), limit)
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		if got, want := time.Since(start), limit/2; got != want {
			t.Fatalf("lockRuntimeFor returned after %v, want %v", got, want)
		}
		if got, ok := ctx.Deadline(); !ok || !got.Equal(start.Add(limit)) {
			t.Fatalf("the deadline is %v after the call, want %v", got.Sub(start), limit)
		}
		// This function holds the lock until it returns.
		if _, _, err := lockRuntimeFor(&mu, t.Context(), limit); !errors.Is(err, errRunscTimeout) {
			t.Fatalf("lockRuntimeFor = %v, want %v", err, errRunscTimeout)
		}
	})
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
	requireEndedBy(t, process, unix.SIGKILL)
}

// requireSpared checks that process was not sent SIGKILL, and ends it. See
// requireKilled.
func requireSpared(t *testing.T, process *exec.Cmd) {
	t.Helper()
	requireEndedBy(t, process, unix.SIGTERM)
}

func requireEndedBy(t *testing.T, process *exec.Cmd, want unix.Signal) {
	t.Helper()
	if err := process.Process.Signal(unix.SIGTERM); err != nil {
		t.Fatalf("cannot signal process: %v", err)
	}
	// A process that a signal ended gives an ExitError.
	if err := process.Wait(); err != nil {
		if _, ok := errors.AsType[*exec.ExitError](err); !ok {
			t.Fatalf("cannot wait for process: %v", err)
		}
	}
	if status := process.ProcessState.Sys().(syscall.WaitStatus); !status.Signaled() || status.Signal() != want {
		t.Fatalf("process ended with %v, want %v", process.ProcessState, want)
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

// TestWedgedRunscCallsReturnCause checks that a runsc call that a deadline or
// a cancellation stops returns the cause: errRunscTimeout for the shim's
// deadline, context.DeadlineExceeded for a caller deadline, and the cause of a
// caller cancellation. A deadline can end a call before runsc starts, which has
// the same result. The caller cancels only after runsc started.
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
		t.Cleanup(func() {
			// t.Context() is canceled before cleanup functions run.
			if err := e.delete(context.Background()); err != nil {
				t.Errorf("cannot delete exec: %v", err)
			}
		})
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
		// hangs is the only runsc command that hangs. If it is empty, all
		// commands hang.
		hangs string
		setup func(*testing.T, *Init)
		call  func(*testing.T, context.Context, *Init) error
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
		{name: "StatusWithFuseAbort", fuseAbort: true, call: status},
		{name: "Kill", call: kill},
		{name: "KillWithFuseAbort", fuseAbort: true, call: kill},
		{name: "KillAfterState", hangs: "kill", call: kill},
		{name: "Delete", hangs: "delete", setup: stopped, call: deleteInit},
		{name: "DeleteWithFuseAbort", fuseAbort: true, hangs: "delete", setup: stopped, call: deleteInit},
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
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				t.Parallel()
				p := newRuntimeWedgedInit(t)
				if mode != "ShimDeadline" {
					p.timeouts.runsc = unboundedRunscTimeout
					p.timeouts.longRunsc = unboundedRunscTimeout
				}
				p.Platform = fakePlatform{}
				p.FuseAbort = tc.fuseAbort
				// An error that runsc logged before must not replace the cause.
				p.runtime.Log = filepath.Join(t.TempDir(), "log.json")
				if err := os.WriteFile(p.runtime.Log, []byte(`{"level":"error","msg":"earlier failure"}`), 0o600); err != nil {
					t.Fatal(err)
				}
				marker := filepath.Join(t.TempDir(), "runsc-started")
				if tc.hangs != "" {
					p.runtime.Command = writeFakeRunsc(t, hangingRunsc(tc.hangs, marker))
				} else {
					p.runtime.Command = writeFakeRunsc(t, "echo started >> "+strconv.Quote(marker)+"\n"+wedgedRunsc)
				}
				if setup := tc.setup; setup != nil {
					setup(t, p)
				}
				ctx := t.Context()
				canceled := fmt.Errorf("caller canceled: %w", context.Canceled)
				switch mode {
				case "CallerDeadline":
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, testTimeouts().runsc)
					defer cancel()
				case "CallerCancel":
					var cancel context.CancelCauseFunc
					ctx, cancel = context.WithCancelCause(ctx)
					defer cancel(nil)
					cancelOnFile(t, marker, func() { cancel(canceled) })
				}
				err := tc.call(t, ctx, p)
				if mode != "CallerCancel" {
					requireCause(t, err, mode == "CallerDeadline")
				} else if !errors.Is(err, canceled) {
					t.Fatalf("error = %v, want %v", err, canceled)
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
		script string
		// notStarted is set if runsc does not exist.
		notStarted bool
		call       func(*testing.T, context.Context, *Init) error
		notFound   bool
	}{
		// containerd ignores only ErrNotFound from the kill of an exec.
		{name: "ExecKill", call: execKill},
		{
			name:   "ExecKillInvalidSignal",
			script: "case \"$*\" in *kill*) echo 'invalid signal' >&2; exit 1;; esac\necho '{\"status\":\"running\"}'",
			call:   execKill,
		},
		{
			name:     "ExecKillNoProcess",
			script:   "echo 'failed to signal pid 1: no such process with PID 1' >&2\nexit 1",
			call:     execKill,
			notFound: true,
		},
		{
			name:     "ExecKillPIDReused",
			script:   "echo 'failed to signal pid 1: process 1 belongs to a different container: \"other\"' >&2\nexit 1",
			call:     execKill,
			notFound: true,
		},
		{
			name:     "ExecKillNoContainer",
			script:   "echo 'loading container: file does not exist' >&2\nexit 1",
			call:     execKill,
			notFound: true,
		},
		{name: "ExecKillNotStarted", notStarted: true, call: execKill},
		{
			name:     "ExecKillStoppedContainer",
			script:   "case \"$*\" in *kill*) exit 1;; esac\necho '{\"status\":\"stopped\"}'",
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
			if tc.notStarted {
				p.runtime.Command = filepath.Join(t.TempDir(), "missing")
			}
			err := tc.call(t, t.Context(), p)
			_, exited := errors.AsType[*runsccmd.ExitError](err)
			if exited == tc.notStarted || errors.Is(err, os.ErrNotExist) != tc.notStarted {
				t.Fatalf("error = %v, want the error of a missing runsc: %t", err, tc.notStarted)
			}
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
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
	neighbor, _ := pinnedTestProcess(t, New("neighbor", nil, stdio.Stdio{}))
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
	requireSpared(t, neighbor)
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
			neighbor, _ := pinnedTestProcess(t, New("neighbor", nil, stdio.Stdio{}))
			p.SetExited(status)
			requireLiveProcess(t, pipe)
			if p.sandboxPidfd < 0 {
				t.Fatal("init exit discarded the still-live sandbox process handle")
			}
			if err := p.Delete(timeOutRunsc(t, p, wedgedRunsc)); !errors.Is(err, errRunscTimeout) {
				t.Fatalf("Delete against a wedged runtime = %v, want %v", err, errRunscTimeout)
			}
			requireKilled(t, sandbox)
			if p.sandboxPidfd != -1 {
				t.Fatal("successful sandbox termination retained its pidfd")
			}
			requireSpared(t, neighbor)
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
		// hangs is the only runsc command that hangs. If it is empty, all of
		// them hang.
		hangs string
		// betweenCommands is set if the deadline ends between two runsc
		// commands.
		betweenCommands bool
		kill            bool
	}{
		{name: "ExplicitKill", sandbox: true, signal: uint32(unix.SIGKILL), all: true, operation: "Kill", kill: true},
		{name: "ExplicitKillAfterState", sandbox: true, signal: uint32(unix.SIGKILL), all: true, operation: "Kill", hangs: "kill", kill: true},
		{name: "ExplicitKillBetweenCommands", sandbox: true, signal: uint32(unix.SIGKILL), all: true, operation: "Kill", betweenCommands: true},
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
		{name: "DeleteAfterKill", sandbox: true, operation: "Delete", hangs: "delete", kill: true},
		{name: "WorkloadDelete", operation: "Delete"},
		{name: "WorkloadDeleteAfterKill", operation: "Delete", hangs: "delete"},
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
			sandbox, _ := pinnedTestProcess(t, p)
			neighborProcess, _ := pinnedTestProcess(t, New("neighbor", nil, stdio.Stdio{}))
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
			switch {
			case tc.callerCanceled:
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				defer cancel()
				endWhileRunscRuns(t, p, wedgedRunsc, cancel)
			case tc.betweenCommands:
				var cancel context.CancelCauseFunc
				ctx, cancel = context.WithCancelCause(ctx)
				defer cancel(nil)
				p.timeouts.runsc = unboundedRunscTimeout
				p.initState = &endedInState{runningState: runningState{p: p}, cancel: cancel}
			case tc.hangs != "":
				var cancel context.CancelCauseFunc
				ctx, cancel = context.WithCancelCause(ctx)
				defer cancel(nil)
				p.timeouts.runsc = unboundedRunscTimeout
				marker := filepath.Join(t.TempDir(), "started")
				p.runtime.Command = writeFakeRunsc(t, hangingRunsc(tc.hangs, marker))
				cancelOnFile(t, marker, func() { cancel(errRunscTimeout) })
			case tc.kill:
				ctx = timeOutRunsc(t, p, wedgedRunsc)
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
			if tc.callerCanceled {
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("error = %v, want %v", err, context.Canceled)
				}
			} else if tc.operation != "KillAll" {
				requireCause(t, err, tc.callerTimeout)
			}
			if tc.kill {
				requireKilled(t, sandbox)
			} else {
				requireSpared(t, sandbox)
			}
			requireSpared(t, neighborProcess)
		})
	}
}

func TestDeleteBoundsBlockedUnmountAndReusesWorker(t *testing.T) {
	t.Parallel()
	p := newRuntimeWedgedInit(t)
	p.Rootfs = t.TempDir()
	p.initState = &stoppedState{process: p}
	p.runtime.Command = writeFakeRunsc(t, "exit 0")
	p.timeouts.runsc = unboundedRunscTimeout
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	release, finished := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	var finishOnce sync.Once
	p.unmountRootfs = func(path string, flags int) error {
		calls.Add(1)
		defer finishOnce.Do(func() { close(finished) })
		if path != p.Rootfs || flags != 0 {
			return fmt.Errorf("unmount(%q, %d), want (%q, 0)", path, flags, p.Rootfs)
		}
		// The first Delete times out while it waits for the unmount.
		cancel(errRunscTimeout)
		<-release
		return nil
	}
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(func() {
		unblock()
		if calls.Load() != 0 {
			<-finished
		}
	})
	if err := p.Delete(ctx); !errors.Is(err, errRunscTimeout) {
		t.Fatalf("Delete error = %v, want bounded unmount failure", err)
	}
	p.timeouts.runsc = testTimeouts().runsc
	if err := p.Delete(t.Context()); !errors.Is(err, errRunscTimeout) {
		t.Fatalf("second Delete error = %v, want bounded unmount failure", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("Delete retries started %d blocked workers, want one", calls.Load())
	}
	p.timeouts.runsc = unboundedRunscTimeout
	unblock()
	<-finished
	if err := p.Delete(t.Context()); err != nil {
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
	// The checkpoint lasts until the test releases it, after both teardown
	// calls.
	started, release := make(chan struct{}), make(chan struct{})
	var checkpointErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		checkpointErr = p.Checkpoint(t.Context(), func(ctx context.Context, _ *runsccmd.Runsc) error {
			close(started)
			<-release
			return context.Cause(ctx)
		})
	}()
	// This is not a cleanup function, because t.Context ends before those run.
	defer func() {
		close(release)
		<-done
		if checkpointErr != nil {
			t.Errorf("checkpoint failed: %v", checkpointErr)
		}
	}()
	select {
	case <-started:
	case <-done:
		t.Fatal("checkpoint returned before it started")
	}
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
	if err := copyPipes(t.Context(), p.io, "", path, os.DevNull, &p.wg, &p.closers); err != nil {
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
				if err := p.Delete(timeOutRunsc(t, p, wedgedRunsc)); !errors.Is(err, errRunscTimeout) {
					t.Fatalf("wedged retry error = %v", err)
				}
				requireKilled(t, sandbox)
			}
		})
	}
}
