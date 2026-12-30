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

// Package runsccmd provides an API to interact with runsc command line.
package runsccmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	runc "github.com/containerd/go-runc"
	"github.com/containerd/log"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
)

// DefaultCommand is the default command for Runsc.
const DefaultCommand = "runsc"

// ProcessMonitor is a subset of runc.ProcessMonitor. It does not include
// StartLocked(), which was added in containerd/runc v1.1.1. This is so that
// we can continue using containerd/containerd v1.4.13 with newer
// containerd/runc versions without breaking build.
type ProcessMonitor interface {
	Start(cmd *exec.Cmd) (chan runc.Exit, error)
	Wait(cmd *exec.Cmd, ch chan runc.Exit) (int, error)
}

// Monitor is the default process monitor to be used by runsc.
var Monitor ProcessMonitor = &LogMonitor{Next: runc.Monitor}

// LogMonitor implements the runc.ProcessMonitor interface. It logs each command
// and forwards the call to another implementation, and it starts a command
// that has a parent-death signal on an OS thread that does not exit before the
// command; see startOnLockedThread.
type LogMonitor struct {
	Next ProcessMonitor
}

// Start implements runc.ProcessMonitor.
func (l *LogMonitor) Start(cmd *exec.Cmd) (chan runc.Exit, error) {
	log.L.Debugf("Executing: %s", cmd.Args)
	if cmd.SysProcAttr != nil && cmd.SysProcAttr.Pdeathsig != 0 {
		return startOnLockedThread(l.Next, cmd)
	}
	return l.Next.Start(cmd)
}

// Wait implements runc.ProcessMonitor.
func (l *LogMonitor) Wait(cmd *exec.Cmd, ch chan runc.Exit) (int, error) {
	status, err := l.Next.Wait(cmd, ch)
	log.L.Debugf("Command exit code: %d, err: %v", status, err)
	return status, err
}

// Runsc is the client to the runsc cli.
type Runsc struct {
	Command      string
	PdeathSignal unix.Signal
	Setpgid      bool
	Root         string
	Log          string
	LogFormat    runc.Format
	PanicLog     string
	Config       map[string]string
	Debug        bool
	DebugLog     string
	DebugLogFD   *int
}

// List returns all containers created inside the provided runsc root directory.
func (r *Runsc) List(context context.Context) ([]*runc.Container, error) {
	data, stderr, err := cmdOutput(r.command(context, "list", "--format=json"), false)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, stderr)
	}
	var out []*runc.Container
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// State returns the state for the container provided by id. If the container
// does not exist, the error wraps ErrContainerNotFound.
func (r *Runsc) State(context context.Context, id string) (*runc.Container, error) {
	data, stderr, err := cmdOutput(r.command(context, "state", id), false)
	if err != nil {
		return nil, containerError(err, stderr)
	}
	var c runc.Container
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// CreateOpts is a set of options to Runsc.Create().
type CreateOpts struct {
	runc.IO
	ConsoleSocket runc.ConsoleSocket

	// PidFile is a path to where a pid file should be created.
	PidFile string

	// UserLog is a path to where runsc user log should be generated.
	UserLog string

	// FSRestoreImagePath is a path to where the filesystem snapshot is stored.
	FSRestoreImagePath string

	// FSRestoreDirect configures direct IO for filesystem restore.
	FSRestoreDirect bool
}

func (o *CreateOpts) args() (out []string, err error) {
	if o.PidFile != "" {
		abs, err := filepath.Abs(o.PidFile)
		if err != nil {
			return nil, err
		}
		out = append(out, "--pid-file", abs)
	}
	if o.ConsoleSocket != nil {
		out = append(out, "--console-socket", o.ConsoleSocket.Path())
	}
	if o.UserLog != "" {
		out = append(out, "--user-log", o.UserLog)
	}
	if o.FSRestoreImagePath != "" {
		out = append(out, "--fs-restore-image-path", o.FSRestoreImagePath)
	}
	if o.FSRestoreDirect {
		out = append(out, "--fs-restore-direct")
	}
	return out, nil
}

// Create creates a new container and returns its pid if it was created successfully.
func (r *Runsc) Create(context context.Context, id, bundle string, opts *CreateOpts) error {
	args := []string{"create", "--bundle", bundle}
	var cio runc.IO
	if opts != nil {
		cio = opts.IO
		oargs, err := opts.args()
		if err != nil {
			return err
		}
		args = append(args, oargs...)
	}
	return runOrError(r.command(context, append(args, id)...), cio)
}

// Pause will pause a running container.
func (r *Runsc) Pause(context context.Context, id string) error {
	if out, _, err := cmdOutput(r.command(context, "pause", id), true); err != nil {
		return fmt.Errorf("unable to pause: %w: %s", err, out)
	}
	return nil
}

// Resume will resume a paused container.
func (r *Runsc) Resume(context context.Context, id string) error {
	if out, _, err := cmdOutput(r.command(context, "resume", id), true); err != nil {
		return fmt.Errorf("unable to resume: %w: %s", err, out)
	}
	return nil
}

// Update the current container with the provided resource spec
// The "-" path reads resources JSON from stdin.
func (r *Runsc) Update(ctx context.Context, id string, resources *specs.LinuxResources) error {
	buf := getBuf()
	defer putBuf(buf)

	if err := json.NewEncoder(buf).Encode(resources); err != nil {
		return err
	}
	args := []string{"update", "--resources=-", id}
	cmd := r.command(ctx, args...)
	cmd.Stdin = buf
	return runOrError(cmd, nil)
}

// Start will start an already created container.
func (r *Runsc) Start(context context.Context, id string, cio runc.IO) error {
	return runOrError(r.command(context, "start", id), cio)
}

// RestoreOpts is a set of options to runsc.Restore().
type RestoreOpts struct {
	ImagePath  string
	Detach     bool
	Direct     bool
	Background bool
}

func (o *RestoreOpts) args() []string {
	var out []string
	if o.ImagePath != "" {
		out = append(out, fmt.Sprintf("--image-path=%s", o.ImagePath))
	}
	if o.Detach {
		out = append(out, "--detach")
	}
	if o.Direct {
		out = append(out, "--direct-io=on")
	}
	if o.Background {
		out = append(out, "--background")
	}
	return out
}

// Restore will restore an already created container.
func (r *Runsc) Restore(context context.Context, id string, cio runc.IO, opts *RestoreOpts) error {
	args := []string{"restore"}
	if opts != nil {
		args = append(args, opts.args()...)
	}
	return runOrError(r.command(context, append(args, id)...), cio)
}

// CheckpointOpts is a set of options to runsc.Checkpoint().
type CheckpointOpts struct {
	ImagePath                 string
	LeaveRunning              bool
	Direct                    bool
	Compression               string
	ExcludeCommittedZeroPages bool
	SaveRestoreExecArgv       string
	SaveRestoreExecTimeout    string
	CudaCheckpointPath        string
	CudaCheckpointSequential  bool
	WorkPath                  string
	FSPath                    string
}

func (o *CheckpointOpts) checkpointArgs() []string {
	var out []string
	if o.ImagePath != "" {
		out = append(out, fmt.Sprintf("--image-path=%s", o.ImagePath))
	}
	if o.LeaveRunning {
		out = append(out, "--leave-running")
	}
	if o.Direct {
		out = append(out, "--direct")
	}
	if o.Compression != "" {
		out = append(out, fmt.Sprintf("--compression=%s", o.Compression))
	}
	if o.ExcludeCommittedZeroPages {
		out = append(out, "--exclude-committed-zero-pages")
	}
	if o.SaveRestoreExecArgv != "" {
		out = append(out, fmt.Sprintf("--save-restore-exec-argv=%s", o.SaveRestoreExecArgv))
	}
	if o.SaveRestoreExecTimeout != "" {
		out = append(out, fmt.Sprintf("--save-restore-exec-timeout=%s", o.SaveRestoreExecTimeout))
	}
	if o.CudaCheckpointPath != "" {
		out = append(out, fmt.Sprintf("--cuda-checkpoint-path=%s", o.CudaCheckpointPath))
	}
	if o.CudaCheckpointSequential {
		out = append(out, "--cuda-checkpoint-sequential")
	}
	if o.WorkPath != "" {
		out = append(out, fmt.Sprintf("--work-path=%s", o.WorkPath))
	}
	return out
}

func (o *CheckpointOpts) fsCheckpointArgs() []string {
	var out []string
	if o.ImagePath != "" {
		out = append(out, fmt.Sprintf("--image-path=%s", o.ImagePath))
	}
	if o.LeaveRunning {
		out = append(out, "--leave-running")
	}
	if o.Direct {
		out = append(out, "--direct")
	}
	if o.FSPath != "" {
		out = append(out, fmt.Sprintf("--path=%s", o.FSPath))
	}
	return out
}

// Checkpoint will checkpoint a container.
func (r *Runsc) Checkpoint(context context.Context, id string, opts *CheckpointOpts) error {
	args := []string{"checkpoint"}
	if opts != nil {
		args = append(args, opts.checkpointArgs()...)
	}
	if out, _, err := cmdOutput(r.command(context, append(args, id)...), true); err != nil {
		return fmt.Errorf("unable to checkpoint: %w: %s", err, out)
	}
	return nil
}

// FSCheckpoint will fscheckpoint a container.
func (r *Runsc) FSCheckpoint(context context.Context, id string, opts *CheckpointOpts) error {
	args := []string{"fscheckpoint"}
	if opts != nil {
		args = append(args, opts.fsCheckpointArgs()...)
	}
	if out, _, err := cmdOutput(r.command(context, append(args, id)...), true); err != nil {
		return fmt.Errorf("unable to fscheckpoint: %w: %s", err, out)
	}
	return nil
}

// WaitOpts specifies options for waiting.
type WaitOpts struct {
	Checkpoint   bool
	Restore      bool
	FSCheckpoint bool
	FSRestore    bool
	PID          int
	RootPID      int
}

func (o *WaitOpts) args() []string {
	var out []string
	if o.Checkpoint {
		out = append(out, "--checkpoint")
	}
	if o.Restore {
		out = append(out, "--restore")
	}
	if o.FSCheckpoint {
		out = append(out, "--fscheckpoint")
	}
	if o.FSRestore {
		out = append(out, "--fsrestore")
	}
	if o.PID > 0 {
		out = append(out, "--pid", strconv.Itoa(o.PID))
	}
	if o.RootPID > 0 {
		out = append(out, "--rootpid", strconv.Itoa(o.RootPID))
	}
	return out
}

type waitResult struct {
	ID         string `json:"id"`
	ExitStatus int    `json:"exitStatus"`
}

// Wait will wait for a running container, and return its exit status.
func (r *Runsc) Wait(context context.Context, id string) (int, error) {
	data, stderr, err := cmdOutput(r.command(context, "wait", id), false)
	if err != nil {
		return 0, fmt.Errorf("%w: %s", err, stderr)
	}
	var res waitResult
	if err := json.Unmarshal(data, &res); err != nil {
		return 0, err
	}
	return res.ExitStatus, nil
}

// WaitWithOptions waits for a container with options.
func (r *Runsc) WaitWithOptions(context context.Context, id string, opts *WaitOpts) (int, error) {
	args := []string{"wait"}
	isCustomWait := false
	if opts != nil {
		args = append(args, opts.args()...)
		isCustomWait = opts.Checkpoint || opts.Restore || opts.FSCheckpoint || opts.FSRestore
	}
	cmd := r.command(context, append(args, id)...)
	if isCustomWait {
		if out, _, err := cmdOutput(cmd, true); err != nil {
			return 0, fmt.Errorf("%w: %s", err, out)
		}
		return 0, nil
	}
	data, stderr, err := cmdOutput(cmd, false)
	if err != nil {
		return 0, fmt.Errorf("%w: %s", err, stderr)
	}
	var res waitResult
	if err := json.Unmarshal(data, &res); err != nil {
		return 0, err
	}
	return res.ExitStatus, nil
}

// ExecOpts is a set of options to runsc.Exec().
type ExecOpts struct {
	runc.IO
	PidFile         string
	InternalPidFile string
	ConsoleSocket   runc.ConsoleSocket
	Detach          bool
}

func (o *ExecOpts) args() (out []string, err error) {
	if o.ConsoleSocket != nil {
		out = append(out, "--console-socket", o.ConsoleSocket.Path())
	}
	if o.Detach {
		out = append(out, "--detach")
	}
	if o.PidFile != "" {
		abs, err := filepath.Abs(o.PidFile)
		if err != nil {
			return nil, err
		}
		out = append(out, "--pid-file", abs)
	}
	if o.InternalPidFile != "" {
		abs, err := filepath.Abs(o.InternalPidFile)
		if err != nil {
			return nil, err
		}
		out = append(out, "--internal-pid-file", abs)
	}
	return out, nil
}

// Exec executes an additional process inside the container based on a full OCI
// Process specification.
func (r *Runsc) Exec(context context.Context, id string, spec specs.Process, opts *ExecOpts) error {
	f, err := os.CreateTemp(os.Getenv("XDG_RUNTIME_DIR"), "runsc-process")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := errors.Join(json.NewEncoder(f).Encode(spec), f.Close()); err != nil {
		return err
	}
	args := []string{"exec", "--process", f.Name()}
	var cio runc.IO
	if opts != nil {
		cio = opts.IO
		oargs, err := opts.args()
		if err != nil {
			return err
		}
		args = append(args, oargs...)
	}
	return runOrError(r.command(context, append(args, id)...), cio)
}

// Run runs the create, start, delete lifecycle of the container and returns
// its exit status after it has exited.
func (r *Runsc) Run(context context.Context, id, bundle string, opts *CreateOpts) (int, error) {
	args := []string{"run", "--bundle", bundle}
	var cio runc.IO
	if opts != nil {
		cio = opts.IO
		oargs, err := opts.args()
		if err != nil {
			return -1, err
		}
		args = append(args, oargs...)
	}
	cmd := r.command(context, append(args, id)...)
	if cio != nil {
		cio.Set(cmd.Cmd)
	}
	return runStatus(cmd, cio)
}

// DeleteOpts is a set of options to runsc.Delete().
type DeleteOpts struct {
	Force bool
}

func (o *DeleteOpts) args() (out []string) {
	if o.Force {
		out = append(out, "--force")
	}
	return out
}

// Delete deletes the container. If the container does not exist, the error wraps
// ErrContainerNotFound.
func (r *Runsc) Delete(context context.Context, id string, opts *DeleteOpts) error {
	args := []string{"delete"}
	if opts != nil {
		args = append(args, opts.args()...)
	}
	if out, _, err := cmdOutput(r.command(context, append(args, id)...), true); err != nil {
		return containerError(err, out)
	}
	return nil
}

// KillOpts specifies options for killing a container and its processes.
type KillOpts struct {
	All bool
	Pid int
}

func (o *KillOpts) args() (out []string) {
	if o.All {
		out = append(out, "--all")
	}
	if o.Pid != 0 {
		out = append(out, "--pid", strconv.Itoa(o.Pid))
	}
	return out
}

// Kill sends the specified signal to the container. If the process does not
// exist, the error wraps ErrProcessNotFound.
func (r *Runsc) Kill(context context.Context, id string, sig int, opts *KillOpts) error {
	args := []string{
		"kill",
	}
	if opts != nil {
		args = append(args, opts.args()...)
	}
	out, _, err := cmdOutput(r.command(context, append(args, id, strconv.Itoa(sig))...), true)
	if err == nil {
		return nil
	}
	// For a process that does not exist, or whose PID now belongs to another
	// container, only the text of the error of the sandbox reaches this process.
	return notFoundError(err, out, ErrProcessNotFound, unix.ESRCH.Error(), "belongs to a different container")
}

// Stats return the stats for a container like cpu, memory, and I/O.
func (r *Runsc) Stats(context context.Context, id string) (*runc.Stats, error) {
	cmd := r.command(context, "events", "--stats", id)
	data, stderr, err := cmdOutput(cmd, false)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, stderr)
	}
	var e runc.Event
	if err := json.Unmarshal(data, &e); err != nil {
		log.L.Debugf("Parsing events error: %v", err)
		return nil, err
	}
	log.L.Debugf("Stats returned, type: %s, stats: %+v", e.Type, e.Stats)
	if e.Type != "stats" {
		return nil, fmt.Errorf(`unexpected event type %q, wanted "stats"`, e.Type)
	}
	if e.Stats == nil {
		return nil, fmt.Errorf(`"runsc events -stat" succeeded but no stat was provided`)
	}
	return e.Stats, nil
}

// Events returns an event stream from runsc for a container with stats and OOM notifications.
func (r *Runsc) Events(context context.Context, id string, interval time.Duration) (chan *runc.Event, error) {
	cmd := r.command(context, "events", fmt.Sprintf("--interval=%ds", int(interval.Seconds())), id)
	rd, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	ec, err := Monitor.Start(cmd.Cmd)
	if err != nil {
		rd.Close()
		return nil, err
	}
	var (
		dec = json.NewDecoder(rd)
		c   = make(chan *runc.Event, 128)
	)
	go func() {
		defer func() {
			close(c)
			rd.Close()
			Monitor.Wait(cmd.Cmd, ec)
		}()
		for {
			var e runc.Event
			if err := dec.Decode(&e); err != nil {
				if err == io.EOF {
					return
				}
				e = runc.Event{
					Type: "error",
					Err:  err,
				}
			}
			c <- &e
		}
	}()
	return c, nil
}

// Ps runs `runsc ps` for the container, and returns an error if it fails.
func (r *Runsc) Ps(context context.Context, id string) error {
	if out, _, err := cmdOutput(r.command(context, "ps", "--format", "json", id), true); err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

// Top returns the table that `runsc ps` prints.
func (r *Runsc) Top(context context.Context, id string) (*runc.TopResults, error) {
	data, stderr, err := cmdOutput(r.command(context, "ps", "--format", "table", id), false)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, stderr)
	}

	topResults, err := runc.ParsePSOutput(data)
	if err != nil {
		return nil, fmt.Errorf("parse runsc ps output: %w", err)
	}
	return topResults, nil
}

// Version returns the output of `runsc -version`.
func (r *Runsc) Version(context context.Context) (string, error) {
	data, stderr, err := cmdOutput(r.command(context, "-version"), false)
	if err != nil {
		return "", fmt.Errorf("failed to get runsc version: %w: %s", err, stderr)
	}
	return strings.TrimSpace(string(data)), nil
}

func (r *Runsc) args() []string {
	var args []string
	if r.Root != "" {
		args = append(args, fmt.Sprintf("--root=%s", r.Root))
	}
	if r.Log != "" {
		args = append(args, fmt.Sprintf("--log=%s", r.Log))
	}
	if r.LogFormat != "" {
		args = append(args, fmt.Sprintf("--log-format=%s", r.LogFormat))
	}
	if r.PanicLog != "" {
		args = append(args, fmt.Sprintf("--panic-log=%s", r.PanicLog))
	}
	for k, v := range r.Config {
		args = append(args, fmt.Sprintf("--%s=%s", k, v))
	}
	if r.Debug {
		args = append(args, "--debug")
	}
	if r.DebugLog != "" {
		args = append(args, fmt.Sprintf("--debug-log=%s", r.DebugLog))
	}
	if r.DebugLogFD != nil {
		args = append(args, fmt.Sprintf("--debug-log-fd=%d", *r.DebugLogFD))
	}
	return args
}

// ExitError is the error of a runsc command that failed by itself. A command
// that did not start or that its context stopped has a different error.
type ExitError struct {
	Command string
	Status  int
}

// Error implements error.Error.
func (e *ExitError) Error() string {
	return fmt.Sprintf("%q did not terminate successfully: exit status %d", e.Command, e.Status)
}

// KilledError is the error of a runsc command that was killed because its
// context ended while it ran. It wraps the cause of the context.
type KilledError struct {
	Command string
	Cause   error
}

// Error implements error.Error.
func (e *KilledError) Error() string {
	return fmt.Sprintf("killed %q: %v", e.Command, e.Cause)
}

// Unwrap returns the cause of the context.
func (e *KilledError) Unwrap() error {
	return e.Cause
}

// ErrContainerNotFound says that a container does not exist. It is not
// os.ErrNotExist, which also says that the runsc binary does not exist.
var ErrContainerNotFound = errors.New("container not found")

// containerError is notFoundError for a command that fails if the container does
// not exist. For such a container, runsc prints os.ErrNotExist, the error of
// container.Load, and only that text reaches this process.
func containerError(err error, output []byte) error {
	return notFoundError(err, output, ErrContainerNotFound, os.ErrNotExist.Error())
}

// ErrProcessNotFound says that a process does not exist in a container.
var ErrProcessNotFound = errors.New("process not found")

// notFoundError returns err, the error of run for a command, with the output of
// the command. The result also wraps notFound if the output contains one of
// texts.
//
// A command that was killed after it printed the text can still have work to
// do, so only the error of a command that exited by itself counts. That is the
// type of err itself: the cause of a context can wrap any error.
func notFoundError(err error, output []byte, notFound error, texts ...string) error {
	withOutput := fmt.Errorf("%w: %s", err, output)
	if _, ok := err.(*ExitError); !ok {
		return withOutput
	}
	for _, text := range texts {
		if bytes.Contains(output, []byte(text)) {
			return errors.Join(withOutput, notFound)
		}
	}
	return withOutput
}

// run is runStatus with an ExitError for a command that fails by itself.
func run(cmd *command, cio runc.IO) error {
	status, err := runStatus(cmd, cio)
	if err != nil {
		return err
	}
	if status != 0 {
		return &ExitError{Command: cmd.Args[0], Status: status}
	}
	return nil
}

// runStatus starts cmd, closes the parent's copies of the files of cio if cio is
// a runc.StartCloser, waits for cmd and returns its exit status. If the end of
// its context killed cmd, the error is a KilledError. If its context ended
// before cmd started, the error wraps the cause of the context. The status is -1
// if there is an error.
func runStatus(cmd *command, cio runc.IO) (int, error) {
	ec, err := Monitor.Start(cmd.Cmd)
	if err != nil {
		return -1, err
	}
	if c, ok := cio.(runc.StartCloser); ok {
		if err := c.CloseAfterStart(); err != nil {
			// Kill fails only if cmd has exited, and Wait can only add that
			// cmd was killed.
			_ = cmd.Process.Kill()
			_, _ = Monitor.Wait(cmd.Cmd, ec)
			return -1, err
		}
	}
	status, err := Monitor.Wait(cmd.Cmd, ec)
	if err != nil {
		return -1, err
	}
	// For a command that SIGKILL ended, the status is 128 plus the signal from
	// the reaper of the shim, and -1 from runc.Monitor.
	if cause := cmd.cancelCause; cause != nil && (status == 128+int(unix.SIGKILL) || status == -1) {
		return -1, &KilledError{Command: cmd.Args[0], Cause: cause}
	}
	// If cmd succeeded but Cmd.Wait failed, as it does after it cuts off the
	// output, runc.Monitor returns 255. The reaper of the shim returns 0, and
	// ProcessState is nil.
	if state := cmd.ProcessState; state != nil && state.Success() {
		return 0, nil
	}
	return status, nil
}

// runOrError runs cmd with cio, which can be nil.
//
// If cmd fails and neither its Stdout nor its Stderr is set, the error has the
// format <error>: <output>.
func runOrError(cmd *command, cio runc.IO) error {
	if cio != nil {
		cio.Set(cmd.Cmd)
	}
	if cmd.Stdout == nil && cmd.Stderr == nil {
		if out, _, err := cmdOutputWithIO(cmd, cio, true); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	}
	return run(cmd, cio)
}

// waitDelay force-closes a command's pipes this long after it dies, so Wait
// cannot stay blocked on fds a grandchild inherited.
var waitDelay = 5 * time.Second

// command is a runsc command.
type command struct {
	*exec.Cmd
	// ctx is the context of the command.
	ctx context.Context
	// cancelCause is the cause of the end of the command's context, if the
	// command still ran then and was sent SIGKILL. The command can still have
	// exited by itself just before the signal. It is set before Monitor.Wait
	// returns.
	cancelCause error
}

// causeContext is a context whose Err method returns the cause of its end.
// exec.Cmd.Start returns Err if the context ended before the start.
type causeContext struct {
	context.Context
}

// Err implements context.Context.Err.
func (c causeContext) Err() error {
	return context.Cause(c.Context)
}

func (r *Runsc) command(ctx context.Context, args ...string) *command {
	path := r.Command
	if path == "" {
		path = DefaultCommand
	}
	cmd := &command{
		Cmd: exec.CommandContext(causeContext{ctx}, path, append(r.args(), args...)...),
		ctx: ctx,
	}
	// The exit status does not tell why the command was killed.
	cmd.Cancel = func() error {
		// Until the command is reaped, Kill succeeds even if it has exited.
		// WNOWAIT leaves the command for Monitor to reap. If waitid(2) fails,
		// the command is already reaped, and Kill returns os.ErrProcessDone.
		var info unix.Siginfo
		err := unix.Waitid(unix.P_PID, cmd.Process.Pid, &info, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil)
		if err == nil && info.Signo != 0 {
			return os.ErrProcessDone
		}
		if err := cmd.Process.Kill(); err != nil {
			return err
		}
		cmd.cancelCause = context.Cause(ctx)
		// This error makes Cmd.Wait return the result of the command, and not
		// the error of the context if the command succeeded before the kill.
		return os.ErrProcessDone
	}
	cmd.WaitDelay = waitDelay
	cmd.SysProcAttr = &unix.SysProcAttr{
		Setpgid: r.Setpgid,
	}
	if r.PdeathSignal != 0 {
		cmd.SysProcAttr.Pdeathsig = r.PdeathSignal
	}

	return cmd
}

// capture collects an output of a command.
type capture struct {
	*bytes.Buffer
	// err is nil only after the end of the output was read. os/exec sets it
	// before Cmd.Wait returns, because it copies the output with ReadFrom.
	err error
}

// ReadFrom implements io.ReaderFrom.ReadFrom.
func (c *capture) ReadFrom(r io.Reader) (int64, error) {
	n, err := c.Buffer.ReadFrom(r)
	c.err = err
	return n, err
}

// cmdOutput runs cmd and returns its stdout and stderr, or, if combined is set,
// both of them as the first result.
//
// A process that cmd started can keep the output open, so that os/exec cuts it
// off after waitDelay. A separate stdout is data, and it is an error if that is
// incomplete. This error also wraps the cause of the context of cmd, if that
// ended meanwhile. Other output only explains why cmd failed, so cmd can succeed
// without the rest of it.
func cmdOutput(cmd *command, combined bool) ([]byte, []byte, error) {
	return cmdOutputWithIO(cmd, nil, combined)
}

// cmdOutputWithIO is cmdOutput for a cmd with the stdin of cio, which can be
// nil.
func cmdOutputWithIO(cmd *command, cio runc.IO, combined bool) ([]byte, []byte, error) {
	stdout := capture{Buffer: getBuf(), err: errors.New("not read")}
	defer putBuf(stdout.Buffer)
	cmd.Stdout = &stdout
	cmd.Stderr = &stdout

	var stderr *bytes.Buffer
	if !combined {
		stderr = getBuf()
		defer putBuf(stderr)
		cmd.Stderr = stderr
	}
	err := run(cmd, cio)
	if err == nil && !combined && stdout.err != nil {
		err = fmt.Errorf("the output of %q is incomplete: %w", cmd.Args[0], errors.Join(stdout.err, context.Cause(cmd.ctx)))
	}
	// The buffers go back to the pool on return, so copy their contents out.
	return cloneBuf(stdout.Buffer), cloneBuf(stderr), err
}

// cloneBuf returns a copy of b's contents that does not alias b.
func cloneBuf(b *bytes.Buffer) []byte {
	if b == nil {
		return nil
	}
	return append([]byte(nil), b.Bytes()...)
}
