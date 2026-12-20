// Copyright 2018 The containerd Authors.
// Copyright 2018 The gVisor Authors.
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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/containerd/console"
	"github.com/containerd/containerd/v2/core/mount"
	google_protobuf "github.com/containerd/containerd/v2/pkg/protobuf/types"
	"github.com/containerd/containerd/v2/pkg/stdio"
	"github.com/containerd/errdefs"
	"github.com/containerd/fifo"
	runc "github.com/containerd/go-runc"
	"github.com/containerd/log"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/shim/v1/extension"
	"gvisor.dev/gvisor/pkg/shim/v1/runsccmd"
	"gvisor.dev/gvisor/pkg/shim/v1/utils"
	"gvisor.dev/gvisor/runsc/gvisorbinaries"
)

const (
	statusStopped = "stopped"
	statusRunning = "running"
)

var errRunscTimeout = fmt.Errorf("runsc operation timed out: %w", context.DeadlineExceeded)

// timeouts holds the time limits of a process. longRunsc must not be shorter
// than runsc, and each FUSE limit must be shorter than runsc.
type timeouts struct {
	// runsc bounds a runsc call and the wait for the runtime lock before it.
	runsc time.Duration
	// longRunsc bounds runsc calls that can take long, such as create,
	// restore and checkpoint, and the wait for the runtime lock before them.
	longRunsc time.Duration
	// fuseWatchdog bounds a runsc state or delete call when FuseAbort is set.
	// When it expires before runsc, the shim aborts the FUSE connections. It
	// also bounds the state query that the shim retries after that abort.
	fuseWatchdog time.Duration
	// fuseKill, fuseKillSIGKILL and fuseKillAll bound a runsc kill call
	// when FuseAbort is set: for most signals, for SIGKILL, and for a kill of
	// all processes. When one expires before runsc, the shim aborts the FUSE
	// connections.
	fuseKill        time.Duration
	fuseKillSIGKILL time.Duration
	fuseKillAll     time.Duration
}

var defaultTimeouts = timeouts{
	runsc:           30 * time.Second,
	longRunsc:       5 * time.Minute,
	fuseWatchdog:    time.Second,
	fuseKill:        2 * time.Second,
	fuseKillSIGKILL: time.Second,
	fuseKillAll:     500 * time.Millisecond,
}

// Init represents an initial process for a container.
type Init struct {
	wg        sync.WaitGroup
	initState initState

	// mu is used to ensure that `Start()` and `Exited()` calls return in
	// the right order when invoked in separate go routines.  This is the
	// case within the shim implementation as it makes use of the reaper
	// interface.
	mu runtimeMutex

	waitBlock chan struct{}

	WorkDir string

	id        string
	Bundle    string
	console   console.Console
	Platform  stdio.Platform
	io        runc.IO
	runtime   *runsccmd.Runsc
	status    int
	exited    time.Time
	pid       int
	closers   []io.Closer
	stdin     io.Closer
	stdio     stdio.Stdio
	Rootfs    string
	IoUID     int
	IoGID     int
	Sandbox   bool
	UserLog   string
	Monitor   ProcessMonitor
	FuseAbort bool
	// K8sPodUID is the Kubernetes Pod UID (UUID) used for resolving host volume
	// mounts under /var/lib/kubelet/pods/<uid>. Note that this is distinct from
	// containerd's SandboxID.
	K8sPodUID string

	// sandboxPidfd pins the sandbox process identity. It is only populated for
	// the sandbox task and is used when explicit SIGKILL --all times out.
	sandboxPidfdMu sync.Mutex
	sandboxPidfd   int
	ioWaitOnce     sync.Once
	ioDone         chan struct{}
	ioCloseOnce    sync.Once
	rootfsCleanup  utils.Cleanup

	// timeouts holds the time limits of the process and its execs.
	timeouts timeouts
	// unmountRootfs unmounts the rootfs of the container on deletion.
	unmountRootfs func(target string, flags int) error
	// ioWaitStarted, if not nil, is called when deletion starts to wait for
	// the container's IO.
	ioWaitStarted func()
}

// NewRunsc returns a new runsc instance for a process.
func NewRunsc(root, path, namespace, runtime string, config map[string]string, spec *specs.Spec) *runsccmd.Runsc {
	if root == "" {
		root = RunscRoot
	}
	return &runsccmd.Runsc{
		Command:      runtime,
		PdeathSignal: unix.SIGKILL,
		Log:          filepath.Join(path, "log.json"),
		LogFormat:    runc.JSON,
		PanicLog:     utils.PanicLogPath(spec),
		Root:         filepath.Join(root, namespace),
		Config:       config,
	}
}

// New returns a new init process.
func New(id string, runtime *runsccmd.Runsc, stdio stdio.Stdio) *Init {
	p := &Init{
		id:            id,
		runtime:       runtime,
		stdio:         stdio,
		status:        0,
		waitBlock:     make(chan struct{}),
		sandboxPidfd:  -1,
		ioDone:        make(chan struct{}),
		timeouts:      defaultTimeouts,
		unmountRootfs: mount.UnmountAll,
	}
	p.initState = &createdState{p: p}
	return p
}

// Create the process with the provided config.
func (p *Init) Create(ctx context.Context, r *CreateConfig) (err error) {
	ctx, cancelRuntime := context.WithTimeoutCause(ctx, p.timeouts.longRunsc, errRunscTimeout)
	defer cancelRuntime()

	var socket *runc.Socket
	if r.Terminal {
		if socket, err = runc.NewTempConsoleSocket(); err != nil {
			return fmt.Errorf("failed to create OCI runtime console socket: %w", err)
		}
		defer socket.Close()
	} else if hasNoIO(r) {
		if p.io, err = runc.NewNullIO(); err != nil {
			return fmt.Errorf("creating new NULL IO: %w", err)
		}
	} else {
		if p.io, err = runc.NewPipeIO(p.IoUID, p.IoGID, withConditionalIO(p.stdio)); err != nil {
			return fmt.Errorf("failed to create OCI runtime io pipes: %w", err)
		}
	}
	// pidFile is the file that will contain the sandbox pid.
	pidFile := filepath.Join(p.Bundle, "init.pid")
	opts := &runsccmd.CreateOpts{
		PidFile:            pidFile,
		FSRestoreImagePath: r.FSRestoreImagePath,
		FSRestoreDirect:    r.FSRestoreDirect,
	}
	if socket != nil {
		opts.ConsoleSocket = socket
	}
	if p.Sandbox {
		opts.IO = p.io
		// UserLog is only useful for sandbox.
		opts.UserLog = p.UserLog
	}
	if err := p.runtime.Create(ctx, r.ID, r.Bundle, opts); err != nil {
		return p.runscError(ctx, err, "OCI runtime create failed")
	}
	pid, err := runc.ReadPidFile(pidFile)
	if err != nil {
		return fmt.Errorf("failed to retrieve OCI runtime container pid: %w", err)
	}
	p.pid = pid
	if p.Sandbox {
		p.pinSandboxPidfd(ctx)
		defer func() {
			if err != nil {
				p.closeSandboxPidfd()
			}
		}()
	}
	if r.Stdin != "" {
		sc, err := fifo.OpenFifo(context.Background(), r.Stdin, unix.O_WRONLY|unix.O_NONBLOCK, 0)
		if err != nil {
			return fmt.Errorf("failed to open stdin fifo %s: %w", r.Stdin, err)
		}
		p.stdin = sc
		p.closers = append(p.closers, sc)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if socket != nil {
		console, err := socket.ReceiveMaster()
		if err != nil {
			return fmt.Errorf("failed to retrieve console master: %w", err)
		}
		console, err = p.Platform.CopyConsole(ctx, console, r.ID, r.Stdin, r.Stdout, r.Stderr, &p.wg)
		if err != nil {
			return fmt.Errorf("failed to start console copy: %w", err)
		}
		p.console = console
	} else if !hasNoIO(r) {
		if err := copyPipes(ctx, p.io, r.Stdin, r.Stdout, r.Stderr, &p.wg, &p.closers); err != nil {
			return fmt.Errorf("failed to start io pipe copy: %w", err)
		}
	}
	return nil
}

func (p *Init) pinSandboxPidfd(ctx context.Context) {
	fd, err := unix.PidfdOpen(p.pid, 0)
	if err != nil {
		log.G(ctx).WithError(err).Warnf("Cannot pin sandbox process %d; timed-out sandbox termination will fail closed", p.pid)
		return
	}
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", p.pid))
	args := strings.Split(string(cmdline), "\x00")
	matchingBundle := false
	for _, arg := range args {
		if bundle, ok := strings.CutPrefix(arg, "--bundle="); ok {
			expected, expectedErr := os.Stat(p.Bundle)
			actual, actualErr := os.Stat(bundle)
			matchingBundle = expectedErr == nil && actualErr == nil && os.SameFile(expected, actual)
			break
		}
	}
	matchingExe := p.sandboxExecutableMatches()
	// The pidfd poll must follow every read of /proc/<pid>. A live process
	// after the reads proves that the reads saw this process, not a later
	// one with the same PID.
	exited, pollErr := pidfdExited(fd)
	var reason string
	switch {
	case err != nil:
		reason = fmt.Sprintf("cannot read its command line: %v", err)
	case pollErr != nil:
		reason = fmt.Sprintf("cannot poll its pidfd: %v", pollErr)
	case exited:
		reason = "it exited"
	case filepath.Base(args[0]) != "runsc-sandbox":
		reason = fmt.Sprintf("its argv[0] is %q", args[0])
	case !matchingBundle:
		reason = "its bundle does not match"
	case !matchingExe:
		reason = "its executable does not match"
	}
	if reason != "" {
		_ = unix.Close(fd)
		log.G(ctx).Warnf("Cannot verify sandbox process %d for container %q: %s; timed-out sandbox termination will fail closed", p.pid, p.id, reason)
		return
	}
	p.sandboxPidfdMu.Lock()
	p.sandboxPidfd = fd
	p.sandboxPidfdMu.Unlock()
}

func (p *Init) sandboxExecutableMatches() bool {
	command := p.runtime.Command
	if command == "" {
		command = runsccmd.DefaultCommand
	}
	path, err := exec.LookPath(command)
	if err != nil {
		return false
	}
	actual, err := os.Stat(fmt.Sprintf("/proc/%d/exe", p.pid))
	if err != nil {
		return false
	}
	matches := func(path string) bool {
		expected, err := os.Stat(path)
		return err == nil && os.SameFile(expected, actual)
	}
	if matches(path) {
		return true
	}
	// runsc resolves sidecars relative to its actual executable, not argv[0].
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	dir, err := gvisorbinaries.DirForExecutable(path)
	return err == nil && (matches(filepath.Join(dir, gvisorbinaries.GvisorSentry.Name)) || matches(filepath.Join(dir, gvisorbinaries.GvisorSentryPluginStack.Name)))
}

// lockRuntime gives the lock wait and the runsc call one shared deadline.
// Client cancellation is observed while waiting, so abandoned ttrpc handlers
// cannot pile up behind one wedged sandbox.
func (p *Init) lockRuntime(parent context.Context) (context.Context, func(), error) {
	return p.lockRuntimeFor(parent, p.timeouts.runsc)
}

func (p *Init) lockRuntimeFor(parent context.Context, timeout time.Duration) (context.Context, func(), error) {
	return lockRuntimeFor(&p.mu, parent, timeout)
}

// runtimeMutex is a zero-value, context-aware lock for runtime and state calls.
type runtimeMutex struct {
	once  sync.Once
	token chan struct{}
}

func (m *runtimeMutex) acquire(ctx context.Context) error {
	m.once.Do(func() { m.token = make(chan struct{}, 1) })
	select {
	case m.token <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *runtimeMutex) Lock() {
	_ = m.acquire(context.Background())
}

func (m *runtimeMutex) Unlock() {
	<-m.token
}

func lockRuntimeFor(mu *runtimeMutex, parent context.Context, timeout time.Duration) (context.Context, func(), error) {
	ctx, cancel := context.WithTimeoutCause(parent, timeout, errRunscTimeout)
	if err := mu.acquire(ctx); err != nil {
		cause := context.Cause(ctx)
		cancel()
		return nil, nil, cause
	}
	if err := context.Cause(ctx); err != nil {
		mu.Unlock() // +checklocksforce: semaphore acquisition succeeded above.
		cancel()
		return nil, nil, err
	}
	return ctx, func() {
		mu.Unlock() // +checklocksforce: releases the successful semaphore acquisition.
		cancel()
	}, nil
}

// Wait waits for the process to exit.
func (p *Init) Wait() {
	<-p.waitBlock
}

// ID returns the ID of the process.
func (p *Init) ID() string {
	return p.id
}

// Pid returns the PID of the process.
func (p *Init) Pid() int {
	return p.pid
}

// ExitStatus returns the exit status of the process.
func (p *Init) ExitStatus() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.status
}

// ExitedAt returns the time when the process exited.
func (p *Init) ExitedAt() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.exited
}

// Status returns the status of the process.
func (p *Init) Status(ctx context.Context) (string, error) {
	ctx, unlock, err := p.lockRuntime(ctx)
	if err != nil {
		return "", err
	}
	defer unlock()

	return p.initState.State(ctx)
}

func (p *Init) state(ctx context.Context) (string, error) {
	if p.FuseAbort {
		if p.isExited() {
			return statusStopped, nil
		}
		// State itself can hang if the sandbox is wedged in Kernel.Pause because of
		// FUSE connections. Ensure we timeout to abort the FUSE connections.
		stateCtx, stateCancel := context.WithTimeout(ctx, p.timeouts.fuseWatchdog)
		c, err := p.runtime.State(stateCtx, p.id)
		stateCancel()
		if err != nil {
			if errors.Is(stateCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
				log.L.Warningf("State query for container %q wedged in Kernel.Pause, aborting FUSE", p.id)
				p.abortFuse()
				// Retry state query once with a fresh context now that FUSE connections are aborted.
				retryCtx, retryCancel := context.WithTimeoutCause(ctx, p.timeouts.fuseWatchdog, errRunscTimeout)
				defer retryCancel()
				c, retryErr := p.runtime.State(retryCtx, p.id)
				if retryErr == nil {
					return p.convertStatus(c.Status), nil
				}
				if strings.Contains(retryErr.Error(), "does not exist") {
					return statusStopped, nil
				}
				return "", p.runscError(retryCtx, retryErr, "OCI runtime state failed")
			}
			if strings.Contains(err.Error(), "does not exist") {
				return statusStopped, nil
			}
			return "", p.runscError(ctx, err, "OCI runtime state failed")
		}
		return p.convertStatus(c.Status), nil
	}
	c, err := p.runtime.State(ctx, p.id)
	if err != nil {
		if strings.Contains(err.Error(), "does not exist") {
			return statusStopped, nil
		}
		return "", p.runscError(ctx, err, "OCI runtime state failed")
	}
	return p.convertStatus(c.Status), nil
}

// Start starts the init process.
func (p *Init) Start(ctx context.Context) error {
	ctx, unlock, err := p.lockRuntimeFor(ctx, p.timeouts.longRunsc)
	if err != nil {
		return err
	}
	defer unlock()

	return p.initState.Start(ctx, nil /* restoreConf */)
}

func (p *Init) start(ctx context.Context, restoreConf *extension.RestoreConfig) error {
	var cio runc.IO
	if !p.Sandbox {
		cio = p.io
	}
	if restoreConf == nil {
		if err := p.runtime.Start(ctx, p.id, cio); err != nil {
			return p.runscError(ctx, err, "OCI runtime start failed")
		}
	} else {
		if err := p.runtime.Restore(ctx, p.id, cio, &runsccmd.RestoreOpts{
			ImagePath:  restoreConf.ImagePath,
			Detach:     true,
			Direct:     restoreConf.Direct,
			Background: restoreConf.Background,
		}); err != nil {
			return p.runscError(ctx, err, "OCI runtime restore failed")
		}
	}
	go func() {
		status, err := p.runtime.Wait(context.Background(), p.id)
		if err != nil {
			log.G(ctx).WithError(err).Errorf("Failed to wait for container %q", p.id)
			p.KillAll(context.Background())
			status = InternalErrorCode
		}
		ExitCh <- Exit{
			Timestamp: time.Now(),
			ID:        p.id,
			Status:    status,
		}
	}()
	if p.FuseAbort {
		go p.monitorGofer(ctx)
	}
	return nil
}

// Restore restores the container from a snapshot.
func (p *Init) Restore(ctx context.Context, conf *extension.RestoreConfig) error {
	ctx, unlock, err := p.lockRuntimeFor(ctx, p.timeouts.longRunsc)
	if err != nil {
		return err
	}
	defer unlock()

	return p.initState.Start(ctx, conf)
}

// CheckpointSandbox checkpoints the sandbox.
func (p *Init) CheckpointSandbox(ctx context.Context, opts *runsccmd.CheckpointOpts) error {
	return p.Checkpoint(ctx, func(ctx context.Context, _ *runsccmd.Runsc) error {
		return p.initState.CheckpointSandbox(ctx, opts)
	})
}

// Checkpoint serializes a checkpoint operation with lifecycle changes.
func (p *Init) Checkpoint(ctx context.Context, call func(context.Context, *runsccmd.Runsc) error) error {
	return p.runtimeCall(ctx, p.timeouts.longRunsc, call)
}

// RuntimeCall runs a bounded operation under the process lifecycle lock.
func (p *Init) RuntimeCall(ctx context.Context, call func(context.Context, *runsccmd.Runsc) error) error {
	return p.runtimeCall(ctx, p.timeouts.runsc, call)
}

func (p *Init) runtimeCall(ctx context.Context, timeout time.Duration, call func(context.Context, *runsccmd.Runsc) error) error {
	ctx, unlock, err := p.lockRuntimeFor(ctx, timeout)
	if err != nil {
		return err
	}
	defer unlock()

	return DoneError(ctx, call(ctx, p.runtime), "runtime call failed")
}

func (p *Init) checkpointSandbox(ctx context.Context, opts *runsccmd.CheckpointOpts) error {
	return p.runtime.Checkpoint(ctx, p.id, opts)
}

// SetExited set the exit status of the init process.
func (p *Init) SetExited(status int) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.initState.SetExited(status)
}

func (p *Init) setExited(status int) {
	if !p.exited.IsZero() {
		log.L.Debugf("Status already set to %d, ignoring status: %d", p.status, status)
		return
	}

	log.L.Debugf("Setting status: %d", status)
	p.exited = time.Now()
	p.status = status
	p.closeExitedSandboxPidfd()
	p.Platform.ShutdownConsole(context.Background(), p.console)
	close(p.waitBlock)
}

// Delete deletes the init process.
func (p *Init) Delete(ctx context.Context) error {
	defer p.closeExitedSandboxPidfd()
	ctx, unlock, err := p.lockRuntime(ctx)
	if err != nil {
		return err
	}
	defer unlock()

	return p.initState.Delete(ctx)
}

func (p *Init) delete(ctx context.Context) error {
	killErr := p.killAllLocked(ctx)
	if cause := context.Cause(ctx); cause != nil {
		p.closeIO()
		if killErr != nil {
			p.killSandboxAfterTimeout(cause, "Delete")
		}
		return cause
	}
	if err := p.waitForIO(ctx); err != nil {
		p.closeIO()
		return err
	}
	if cause := context.Cause(ctx); cause != nil {
		p.closeIO()
		return cause
	}

	var err error
	if p.FuseAbort {
		// Arm watchdog for delete operation for FUSE mounts. They have been
		// observed to wedge in Kernel.Pause.
		watchdogCtx, cancel := context.WithTimeout(ctx, p.timeouts.fuseWatchdog)
		err = p.runtime.Delete(watchdogCtx, p.id, nil)
		cancel()
		if err != nil && errors.Is(watchdogCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			log.L.Warningf("Container %q delete wedged in Kernel.Pause, aborting FUSE connections", p.id)
			p.abortFuse()
			err = p.runtime.Delete(ctx, p.id, nil)
		}
	} else {
		err = p.runtime.Delete(ctx, p.id, nil)
	}
	if err != nil && errors.Is(context.Cause(ctx), errRunscTimeout) {
		p.closeIO()
		p.killSandboxAfterTimeout(context.Cause(ctx), "Delete")
	}
	if err != nil {
		// ignore errors if a runtime has already deleted the process
		// but we still hold metadata and pipes
		//
		// this is common during a checkpoint, runc will delete the container state
		// after a checkpoint and the container will no longer exist within runc
		if strings.Contains(err.Error(), "does not exist") {
			err = nil
		} else {
			err = p.runscError(ctx, err, "failed to delete task")
		}
	}
	p.closeIO()
	if err == nil {
		p.closeSandboxPidfd()
	}
	unmount, rootfs := p.unmountRootfs, p.Rootfs
	if err2 := p.rootfsCleanup.Run(ctx, utils.CleanupLockPath(p.runtime.Root, p.id), func() error { return unmount(rootfs, 0) }); err2 != nil {
		log.G(ctx).WithError(err2).Warn("failed to cleanup rootfs mount")
		if err == nil {
			err = fmt.Errorf("failed rootfs umount: %w", err2)
		}
	}
	return err
}

func (p *Init) waitForIO(ctx context.Context) error {
	if p.ioWaitStarted != nil {
		p.ioWaitStarted()
	}
	p.ioWaitOnce.Do(func() {
		go func() {
			p.wg.Wait()
			close(p.ioDone)
		}()
	})
	select {
	case <-p.ioDone:
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

func (p *Init) closeIO() {
	p.ioCloseOnce.Do(func() {
		for _, c := range p.closers {
			_ = c.Close()
		}
		if p.io != nil {
			_ = p.io.Close()
		}
	})
}

func (p *Init) killSandboxAfterTimeout(cause error, operation string) {
	if !p.Sandbox || !errors.Is(cause, errRunscTimeout) {
		return
	}
	p.sandboxPidfdMu.Lock()
	defer p.sandboxPidfdMu.Unlock()
	if p.sandboxPidfd < 0 {
		return
	}
	if err := unix.PidfdSendSignal(p.sandboxPidfd, unix.SIGKILL, nil, 0); err != nil {
		log.L.WithError(err).Errorf("Failed to terminate unresponsive sandbox %q after %s timed out", p.id, operation)
		return
	}
	log.L.Errorf("Terminated unresponsive sandbox %q after its %s exceeded %v", p.id, operation, p.timeouts.runsc)
	p.closeSandboxPidfdLocked()
}

// Init exit metadata does not prove that the shared sandbox process has exited.
func (p *Init) closeExitedSandboxPidfd() {
	p.sandboxPidfdMu.Lock()
	defer p.sandboxPidfdMu.Unlock()
	if p.sandboxPidfd < 0 {
		return
	}
	exited, err := pidfdExited(p.sandboxPidfd)
	switch {
	case errors.Is(err, errPidfdNotOpen):
		// The descriptor number can now refer to another file. Never close it
		// or send a signal through it.
		log.L.WithError(err).Errorf("Lost the sandbox pidfd of container %q", p.id)
		p.sandboxPidfd = -1
	case err == nil && exited:
		p.closeSandboxPidfdLocked()
	}
}

// errPidfdNotOpen is the error of pidfdExited for a descriptor that is not
// open.
var errPidfdNotOpen = errors.New("pidfd is not open")

// pidfdExited reports whether the process of the pidfd fd has exited.
func pidfdExited(fd int) (bool, error) {
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(poll, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		revents := poll[0].Revents
		switch {
		case err != nil:
			return false, err
		case n == 0:
			return false, nil
		case revents&(unix.POLLIN|unix.POLLHUP) != 0:
			return true, nil
		case revents&unix.POLLNVAL != 0:
			return false, fmt.Errorf("poll of pidfd %d: %w", fd, errPidfdNotOpen)
		}
		return false, fmt.Errorf("poll of pidfd %d returned events %#x", fd, revents)
	}
}

func (p *Init) closeSandboxPidfd() {
	p.sandboxPidfdMu.Lock()
	defer p.sandboxPidfdMu.Unlock()
	p.closeSandboxPidfdLocked()
}

func (p *Init) closeSandboxPidfdLocked() {
	if p.sandboxPidfd < 0 {
		return
	}
	_ = unix.Close(p.sandboxPidfd)
	p.sandboxPidfd = -1
}

// Resize resizes the init processes console.
func (p *Init) Resize(ws console.WinSize) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.console == nil {
		return nil
	}
	return p.console.Resize(ws)
}

func (p *Init) resize(ws console.WinSize) error {
	if p.console == nil {
		return nil
	}
	return p.console.Resize(ws)
}

// Kill kills the init process.
func (p *Init) Kill(ctx context.Context, signal uint32, all bool) error {
	ctx, unlock, err := p.lockRuntime(ctx)
	if err != nil {
		return err
	}
	defer unlock()

	err = p.initState.Kill(ctx, signal, all)
	if err != nil {
		p.killSandboxAfterExplicitKillTimeout(context.Cause(ctx), signal, all)
	}
	return err
}

func (p *Init) killSandboxAfterExplicitKillTimeout(cause error, signal uint32, all bool) {
	if unix.Signal(signal) != unix.SIGKILL || !all {
		return
	}
	p.killSandboxAfterTimeout(cause, "explicit SIGKILL --all")
}

func (p *Init) kill(ctx context.Context, signal uint32, all bool) error {
	var (
		killErr error
		backoff = 100 * time.Millisecond
	)
	timeout := time.Second
	if p.FuseAbort {
		// Increase the timeout for FUSE abort cases so we can attempt to kill the container
		// gracefully with SIGTERM.
		timeout = 10 * time.Second
	}
	for start := time.Now(); time.Since(start) < timeout; {
		var (
			state string
			err   error
		)
		if p.FuseAbort {
			// State itself can hang if the sandbox is wedged in Kernel.Pause because of
			// FUSE connections. Ensure we timeout to abort the FUSE connections.
			stateCtx, stateCancel := context.WithTimeout(ctx, p.timeouts.fuseWatchdog)
			state, err = p.initState.State(stateCtx)
			stateCancel()
			if err != nil && errors.Is(stateCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
				log.L.Warningf("State query for container %q wedged in Kernel.Pause; aborting FUSE connections", p.id)
				p.abortFuse()
				if p.Sandbox && unix.Signal(signal) == unix.SIGKILL && all {
					// A timed-out state query cannot prove that the sandbox has exited.
					return DoneError(ctx, p.killRuntime(ctx, int(signal), &runsccmd.KillOpts{All: true}), "OCI runtime kill failed")
				}
				state = statusStopped
			}
		} else {
			state, err = p.initState.State(ctx)
		}
		if err != nil && state != statusStopped {
			// The state query already describes its error, but the FUSE
			// watchdog's deadline can hide the cause of ctx.
			if cause := context.Cause(ctx); cause != nil && !errors.Is(err, cause) {
				return DoneError(ctx, err, "OCI runtime state failed")
			}
			return err
		}
		// For runsc, signal only works when container is running state.
		// If the container is not in running state, directly return
		// "no such process"
		if state == statusStopped {
			return fmt.Errorf("no such process: %w", errdefs.ErrNotFound)
		}
		killErr = p.killRuntime(ctx, int(signal), &runsccmd.KillOpts{All: all})
		if killErr == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return DoneError(ctx, killErr, "OCI runtime kill failed")
		case <-time.After(backoff):
		}
		backoff *= 2
	}
	return p.runscError(ctx, killErr, "kill timeout")
}

// KillAll kills all processes belonging to the init process. If
// `runsc kill --all` returns error, assume the container has already stopped.
func (p *Init) KillAll(context context.Context) {
	ctx, unlock, err := p.lockRuntime(context)
	if err != nil {
		log.L.Warningf("Cannot lock container %q for KillAll: %v", p.id, err)
		return
	}
	defer unlock()
	_ = p.killAllLocked(ctx)
}

func (p *Init) killAllLocked(ctx context.Context) error {
	if err := p.killRuntime(ctx, int(unix.SIGKILL), &runsccmd.KillOpts{All: true}); err != nil {
		log.L.Warningf("Ignoring error killing container %q: %v", p.id, err)
		return err
	}
	return nil
}

func (p *Init) killRuntime(ctx context.Context, signal int, opts *runsccmd.KillOpts) error {
	if p.FuseAbort {
		// Increase the timeout for FUSE abort cases so we can attempt to kill the container
		// gracefully with SIGTERM.
		timeout := p.timeouts.fuseKill
		if signal == int(unix.SIGKILL) {
			timeout = p.timeouts.fuseKillSIGKILL
		}
		// If all is set, we need to kill all processes in the container.
		if opts != nil && opts.All {
			timeout = p.timeouts.fuseKillAll
		}
		watchdogCtx, cancel := context.WithTimeout(ctx, timeout)
		err := p.runtime.Kill(watchdogCtx, p.id, signal, opts)
		cancel()
		if err != nil && errors.Is(watchdogCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			log.L.Warningf("Container %q kill (signal %d) wedged in Kernel.Pause, aborting FUSE connections", p.id, signal)
			p.abortFuse()
			return p.runtime.Kill(ctx, p.id, signal, opts)
		}
		return err
	}
	return p.runtime.Kill(ctx, p.id, signal, opts)
}

// Stdin returns the stdin of the process.
func (p *Init) Stdin() io.Closer {
	return p.stdin
}

// Runtime returns the OCI runtime configured for the init process.
func (p *Init) Runtime() *runsccmd.Runsc {
	return p.runtime
}

// Exec returns a new child process.
func (p *Init) Exec(ctx context.Context, path string, r *ExecConfig) (extension.Process, error) {
	ctx, unlock, err := p.lockRuntime(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()

	return p.initState.Exec(ctx, path, r)
}

// exec returns a new exec'd process.
func (p *Init) exec(path string, r *ExecConfig) (extension.Process, error) {
	var spec specs.Process
	if err := json.Unmarshal(r.Spec.Value, &spec); err != nil {
		return nil, err
	}
	spec.Terminal = r.Terminal

	e := &execProcess{
		id:     r.ID,
		path:   path,
		parent: p,
		spec:   spec,
		stdio: stdio.Stdio{
			Stdin:    r.Stdin,
			Stdout:   r.Stdout,
			Stderr:   r.Stderr,
			Terminal: r.Terminal,
		},
		waitBlock: make(chan struct{}),
	}
	e.execState = &execCreatedState{p: e}
	return e, nil
}

func (p *Init) Stats(ctx context.Context, id string) (*runc.Stats, error) {
	ctx, unlock, err := p.lockRuntime(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()

	stats, err := p.initState.Stats(ctx, id)
	return stats, DoneError(ctx, err, "OCI runtime stats failed")
}

// Update applies resource changes from JSON LinuxResources in the protobuf Any.
func (p *Init) Update(ctx context.Context, r *google_protobuf.Any) error {
	ctx, unlock, err := p.lockRuntime(ctx)
	if err != nil {
		return err
	}
	defer unlock()

	if r == nil {
		return fmt.Errorf("resources are required: %w", errdefs.ErrInvalidArgument)
	}
	var resources specs.LinuxResources
	if err := json.Unmarshal(r.Value, &resources); err != nil {
		return fmt.Errorf("decoding resources: %w", err)
	}
	return DoneError(ctx, p.runtime.Update(ctx, p.id, &resources), "OCI runtime update failed")
}

func (p *Init) stats(ctx context.Context, id string) (*runc.Stats, error) {
	return p.Runtime().Stats(ctx, id)
}

// Stdio returns the stdio of the process.
func (p *Init) Stdio() stdio.Stdio {
	return p.stdio
}

// DoneError returns err, or, if err is set and ctx ended, an error that wraps
// the cause of ctx. When ctx ends, the call is stopped, so err does not tell
// why the call failed; the returned error holds msg and err as text only. If
// err has an errdefs type, such as errdefs.ErrNotFound, DoneError returns err.
func DoneError(ctx context.Context, err error, msg string) error {
	if err == nil || ctx.Err() == nil {
		return err
	}
	switch errdefs.Resolve(err) {
	case errdefs.ErrUnknown, context.Canceled, context.DeadlineExceeded:
		return fmt.Errorf("%s: %w (stopped call: %v)", msg, context.Cause(ctx), err)
	}
	return err
}

// runscError is like DoneError, but if ctx did not end, it returns the error
// of runtimeError: the message that runsc logged if there is one, and err with
// msg otherwise.
func (p *Init) runscError(ctx context.Context, err error, msg string) error {
	if ctx.Err() == nil {
		return p.runtimeError(err, msg)
	}
	return DoneError(ctx, err, msg)
}

func (p *Init) runtimeError(rErr error, msg string) error {
	if rErr == nil {
		return nil
	}

	rMsg, err := getLastRuntimeError(p.runtime)
	switch {
	case err != nil:
		return fmt.Errorf("%s: %w (unable to retrieve OCI runtime error: %v)", msg, rErr, err)
	case rMsg == "":
		return fmt.Errorf("%s: %w", msg, rErr)
	default:
		return fmt.Errorf("%s: %s", msg, rMsg)
	}
}

func (p *Init) convertStatus(status string) string {
	if status == "created" && !p.Sandbox && p.status == InternalErrorCode {
		// Treat start failure state for non-root container as stopped.
		return statusStopped
	}
	return status
}

func withConditionalIO(c stdio.Stdio) runc.IOOpt {
	return func(o *runc.IOOption) {
		o.OpenStdin = c.Stdin != ""
		o.OpenStdout = c.Stdout != ""
		o.OpenStderr = c.Stderr != ""
	}
}
