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

// Package client provides programmatic access to gVisor sandboxes and
// containers without spawning runsc subprocesses.
package client

import (
	"context"
	"errors"
	"fmt"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/container"
)

// Client provides programmatic access to containers managed in a runsc root directory.
type Client struct {
	conf *config.Config
}

// New creates a new Client configured with the specified Config.
// If conf is nil or has an empty RootDir, config.DefaultRootDir() is used.
func New(conf *config.Config) *Client {
	if conf == nil {
		conf = &config.Config{}
	}
	if conf.RootDir == "" {
		conf.RootDir = config.DefaultRootDir()
	}
	return &Client{conf: conf}
}

// NewFromRootDir creates a new Client configured for the specified root directory.
// If rootDir is empty, config.DefaultRootDir() is used.
func NewFromRootDir(rootDir string) *Client {
	return New(&config.Config{RootDir: rootDir})
}

// RootDir returns the root directory associated with this client.
func (c *Client) RootDir() string {
	return c.conf.RootDir
}

// Config returns the configuration associated with this client.
func (c *Client) Config() *config.Config {
	return c.conf
}

// Load loads a container by ID from the root directory. A container loaded
// with LoadOpts.ReadOnly may only be passed to methods that do not change it.
func (c *Client) Load(ctx context.Context, id string, opts container.LoadOpts) (*container.Container, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if id == "" {
		return nil, errors.New("container ID is empty")
	}
	return container.Load(c.conf.RootDir, container.FullID{ContainerID: id}, opts)
}

// List returns the full IDs of all containers in the root directory.
func (c *Client) List(ctx context.Context) ([]container.FullID, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return container.List(c.conf.RootDir)
}

// State returns the OCI state metadata for the container with the given ID.
func (c *Client) State(ctx context.Context, id string) (specs.State, error) {
	if err := ctx.Err(); err != nil {
		return specs.State{}, err
	}
	cont, err := c.Load(ctx, id, container.LoadOpts{ReadOnly: true})
	if err != nil {
		return specs.State{}, fmt.Errorf("loading container %q: %w", id, err)
	}
	return cont.State(), nil
}

// Spec returns the OCI specification for the container with the given ID.
func (c *Client) Spec(ctx context.Context, id string) (*specs.Spec, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cont, err := c.Load(ctx, id, container.LoadOpts{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("loading container %q: %w", id, err)
	}
	return cont.Spec, nil
}

// Pause pauses the container with the given ID.
func (c *Client) Pause(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cont, err := c.Load(ctx, id, container.LoadOpts{})
	if err != nil {
		return fmt.Errorf("loading container %q: %w", id, err)
	}
	return cont.Pause()
}

// Resume resumes the container with the given ID.
func (c *Client) Resume(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cont, err := c.Load(ctx, id, container.LoadOpts{})
	if err != nil {
		return fmt.Errorf("loading container %q: %w", id, err)
	}
	return cont.Resume()
}

// KillOpts configures signal delivery to a container.
//
// At most one of All, PID, and PGID may be set. If none is set, the signal is
// delivered to the container's init process. A signal to a process or a
// process group requires a Running container.
type KillOpts struct {
	// Signal is the signal to deliver, in the range 0 to
	// linux.SignalMaximum. There is no default: the zero value is signal 0,
	// which delivers nothing and only checks that the target exists.
	//
	// A container in the Created state has no process to signal. A signal
	// to such a container stops it if it is SIGKILL or SIGTERM; every other
	// signal, including 0, reports success without doing anything.
	Signal unix.Signal

	// All delivers the signal to all processes in the container.
	All bool

	// PID delivers the signal to the process with this PID in the sandbox's
	// root PID namespace. Zero selects no process: the signal goes to the
	// container's init process.
	PID int32

	// PGID delivers the signal to all processes in the process group with
	// this PGID in the sandbox's root PID namespace. Zero selects no process
	// group: the signal goes to the container's init process.
	PGID int32
}

// Validate returns an error if Signal is out of range, if PID or PGID is
// negative, or if more than one of All, PID, and PGID is set.
func (o KillOpts) Validate() error {
	if o.Signal < 0 || o.Signal > linux.SignalMaximum {
		return fmt.Errorf("invalid signal %d", int(o.Signal))
	}
	if o.PID < 0 {
		return fmt.Errorf("invalid pid %d", o.PID)
	}
	if o.PGID < 0 {
		return fmt.Errorf("invalid pgid %d", o.PGID)
	}
	modes := 0
	if o.All {
		modes++
	}
	if o.PID != 0 {
		modes++
	}
	if o.PGID != 0 {
		modes++
	}
	if modes > 1 {
		return errors.New("at most one of all, pid, and pgid may be set")
	}
	return nil
}

// signal delivers the signal selected by opts to cont. opts must be valid.
func signal(cont *container.Container, opts KillOpts) error {
	switch {
	case opts.PID != 0:
		if err := cont.SignalProcess(opts.Signal, opts.PID); err != nil {
			return fmt.Errorf("signaling pid %d: %w", opts.PID, err)
		}
	case opts.PGID != 0:
		if err := cont.SignalProcessGroup(opts.Signal, opts.PGID); err != nil {
			return fmt.Errorf("signaling process group %d: %w", opts.PGID, err)
		}
	default:
		return cont.SignalContainer(opts.Signal, opts.All)
	}
	return nil
}

// Kill delivers a signal to the container with the given ID, or to a process
// or process group in it. The options are validated before the container is
// loaded. ctx is checked when loading the container; the signal delivery itself
// does not stop when ctx is canceled.
func (c *Client) Kill(ctx context.Context, id string, opts KillOpts) error {
	if err := opts.Validate(); err != nil {
		return err
	}
	cont, err := c.Load(ctx, id, container.LoadOpts{})
	if err != nil {
		return fmt.Errorf("loading container %q: %w", id, err)
	}
	return signal(cont, opts)
}

// KillContainer delivers a signal to cont, or to a process or process group in
// it. A terminating signal stops a container in the Created state, so cont
// must not have been loaded with LoadOpts.ReadOnly.
func KillContainer(cont *container.Container, opts KillOpts) error {
	if cont == nil {
		return errors.New("container is nil")
	}
	if cont.ReadOnly() {
		return fmt.Errorf("container %q was loaded read-only", cont.ID)
	}
	if err := opts.Validate(); err != nil {
		return err
	}
	return signal(cont, opts)
}
