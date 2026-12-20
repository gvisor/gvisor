// Copyright 2026 The containerd Authors.
// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package shimutils provides utility functions for testing the shim. It is intended to be used in
// conjunction with the containerd testing framework.
package shimutils

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
	eventtypes "github.com/containerd/containerd/api/events"
	task "github.com/containerd/containerd/api/runtime/task/v3"
	events "github.com/containerd/containerd/api/services/ttrpc/events/v1"
	ttrpc "github.com/containerd/ttrpc"
	typeurl "github.com/containerd/typeurl/v2"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
	"gvisor.dev/gvisor/pkg/cleanup"
	"gvisor.dev/gvisor/pkg/shim/v1/runtimeoptions"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

// Namespace is the containerd namespace of the shims. runsc uses the directory
// with this name in the root directory of a shim as its own root directory.
const Namespace = "default"

// RemoveRoot removes the root directory of shims that have exited.
func RemoveRoot(root string) error {
	// As root, runsc mounts its null network namespace in its root directory
	// and leaves it there. RemoveAll fails while there is a mount.
	specutils.UnmountNullNetNS(filepath.Join(root, Namespace))
	return os.RemoveAll(root)
}

// GetRunscPath returns the path to the runsc binary.
func GetRunscPath() (string, error) {
	return testutil.FindRunsc()
}

// GetShimPath returns the path to the containerd-shim-runsc-v1 binary.
func GetShimPath() (string, error) {
	return testutil.FindFile("release/containerd-shim-runsc-v1")
}

// NewSandboxSpec returns a new sandbox spec running "sleep 100000".
func NewSandboxSpec() *specs.Spec {
	return NewSandboxSpecWithArgs("sleep", "100000")
}

// NewSandboxSpecWithArgs returns a new sandbox spec with custom command arguments.
func NewSandboxSpecWithArgs(args ...string) *specs.Spec {
	spec := newSpec(args...)
	spec.Annotations[specutils.ContainerdContainerTypeAnnotation] = specutils.ContainerdContainerTypeSandbox
	return spec
}

// NewContainerSpec returns a new container spec.
func NewContainerSpec(sandboxID string, args []string) *specs.Spec {
	spec := newSpec(args...)
	spec.Annotations[specutils.ContainerdContainerTypeAnnotation] = specutils.ContainerdContainerTypeContainer
	spec.Annotations[specutils.ContainerdSandboxIDAnnotation] = sandboxID
	return spec
}

func newSpec(args ...string) *specs.Spec {
	spec := testutil.NewSpecWithArgs(args...)
	// When already running as root (e.g. via specutils.MaybeRunAsRoot in benchmarks),
	// return the base spec directly without adding a nested UserNamespace or UID/GID
	// mappings. Unprivileged unit tests (os.Getuid() != 0) need the UserNamespace below
	// to map the current host user to root inside the container.
	if os.Getuid() == 0 {
		return spec
	}
	if spec.Linux == nil {
		spec.Linux = &specs.Linux{}
	}
	spec.Linux.Namespaces = []specs.LinuxNamespace{
		{
			Type: specs.PIDNamespace,
		},
		{
			Type: specs.MountNamespace,
		},
		{
			Type: specs.UserNamespace,
		},
	}
	spec.Linux.UIDMappings = []specs.LinuxIDMapping{
		{
			ContainerID: 0,
			HostID:      uint32(os.Getuid()),
			Size:        1,
		},
	}
	spec.Linux.GIDMappings = []specs.LinuxIDMapping{
		{
			ContainerID: 0,
			HostID:      uint32(os.Getgid()),
			Size:        1,
		},
	}
	spec.Process.User = specs.User{
		UID: uint32(os.Getuid()),
		GID: uint32(os.Getgid()),
	}
	return spec
}

// Container is a test container.
type Container struct {
	id     string
	bundle string
	spec   *specs.Spec
}

// NewContainer creates a new container with the given spec and returns it. It also creates the
// necessary directory structure and files for the container to run.
func NewContainer(spec *specs.Spec, containerd *MockContainerd) (*Container, error) {
	c := &Container{
		id:   testutil.RandomContainerID(),
		spec: spec,
	}

	if err := c.createDirectoryStructure(containerd.wd); err != nil {
		return nil, err
	}
	if err := c.writeSpec(spec); err != nil {
		return nil, err
	}

	return c, nil

}

// ID returns the ID of the container.
func (c *Container) ID() string {
	return c.id
}

// Bundle returns the path to the bundle directory of the container.
func (c *Container) Bundle() string {
	return c.bundle
}

func (c *Container) createDirectoryStructure(wd string) error {
	bundle := filepath.Join(wd, fmt.Sprintf("bundle-%s", c.id))
	if err := os.MkdirAll(bundle, 0o777); err != nil {
		return err
	}

	c.bundle = bundle
	return nil
}

func (c *Container) writeSpec(spec *specs.Spec) error {
	specPath := filepath.Join(c.bundle, "config.json")
	b, err := json.Marshal(spec)
	if err != nil {
		return err
	}
	if err := os.WriteFile(specPath, b, 0755); err != nil {
		return err
	}
	return nil
}

// dummyEventsServer is a mock implementation of the events service.
type dummyEventsServer struct {
	t  testing.TB
	ch chan any

	mu     sync.Mutex
	events []any
}

// Forward forwards the event to the event channel.
func (s *dummyEventsServer) Forward(ctx context.Context, req *events.ForwardRequest) (*emptypb.Empty, error) {
	if req.Envelope != nil && req.Envelope.Event != nil {
		evt, err := typeurl.UnmarshalAny(req.Envelope.Event)
		if err != nil {
			s.t.Errorf("dummyEventsServer: failed to unmarshal event: %v", err)
			return &emptypb.Empty{}, nil
		}

		s.mu.Lock()
		s.events = append(s.events, evt)
		s.mu.Unlock()

		select {
		case s.ch <- evt:
		default:
			s.t.Errorf("dummyEventsServer: event channel full, NextEvent will not return %v", evt)
		}
	} else {
		s.t.Errorf("dummyEventsServer: received nil envelope or event: %+v", req)
	}
	return &emptypb.Empty{}, nil
}

func (s *dummyEventsServer) getEvents() []any {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := make([]any, len(s.events))
	copy(copied, s.events)
	return copied
}

func (s *dummyEventsServer) clearEvents() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = nil
}

// Server is a child process that serves a Unix domain socket.
type Server struct {
	cmd     *exec.Cmd
	logPath string

	// exited is closed when the process has exited.
	exited chan struct{}
	// waitErr is the result of cmd.Wait. It is set before exited is closed.
	waitErr error
}

// StartServer starts cmd with its output in logFile, and returns the process
// and a connection to socket. It waits until the process accepts connections,
// and fails if the process exits before that.
func StartServer(cmd *exec.Cmd, logFile *os.File, socket string) (*Server, net.Conn, error) {
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		return nil, nil, fmt.Errorf("failed to start %s: %w", cmd.Path, err)
	}
	s := &Server{cmd: cmd, logPath: logFile.Name(), exited: make(chan struct{})}
	go func() {
		s.waitErr = cmd.Wait()
		close(s.exited)
	}()

	for {
		conn, err := net.Dial("unix", socket)
		if err == nil {
			return s, conn, nil
		}
		// The process creates the socket file with bind, and accepts
		// connections only after listen.
		if !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ECONNREFUSED) {
			return nil, nil, errors.Join(fmt.Errorf("failed to connect to %s: %w", cmd.Path, err), s.Stop())
		}
		select {
		case <-s.exited:
			return nil, nil, s.exitError()
		case <-time.After(50 * time.Microsecond): // Benchmarks measure this wait.
		}
	}
}

// Stop kills the process if it still runs, and waits until it has exited.
func (s *Server) Stop() error {
	if err := s.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("failed to kill %s: %w", s.cmd.Path, err)
	}
	<-s.exited
	return nil
}

// exitError describes the exit of the process, which must have exited.
func (s *Server) exitError() error {
	log, err := os.ReadFile(s.logPath)
	return errors.Join(fmt.Errorf("%s exited: %v; log:\n%s", s.cmd.Path, s.cmd.ProcessState, log), s.waitErr, err)
}

// MockContainerd plays the role of containerd to test the shim. It creates
// the necessary directory structure and files for the shim to run and sends requests to the shim.
type MockContainerd struct {
	t             testing.TB
	wd            string
	shim          *Server
	eventServer   *ttrpc.Server
	eventListener net.Listener
	eventWd       string
	eventSocket   string
	eventsImpl    *dummyEventsServer
	client        task.TTRPCTaskService
	logFile       *os.File

	// benchMode reduces the overhead of each iteration. The benchmark calls
	// Cleanup, which also removes the working directory.
	benchMode bool
}

// We need a directory structure to save and other artifacts. The directory
// structure is as follows:
//
//	working_dir/
//    config.toml // runsc config
//	  bundle-%ID%/
//	    config.json
//	  bundle-%ID2%/
//	    config.json
//	  shim.%ID%.log
//	  shim.%ID2%.log
//
// We need this directory structure to be created before we can start the
// shim.

// NewMockContainerdWithSuffix creates a new MockContainerd with a custom suffix for the working directory to avoid conflicts.
func NewMockContainerdWithSuffix(t testing.TB, suffix string, shimArgsOverrides, runscArgsOverrides map[string]any) *MockContainerd {
	return newMockContainerdWithSuffix(t, suffix, shimArgsOverrides, runscArgsOverrides, false /* benchMode */)
}

func newMockContainerdWithSuffix(t testing.TB, suffix string, shimArgsOverrides, runscArgsOverrides map[string]any, benchMode bool) *MockContainerd {
	s := &MockContainerd{
		t:         t,
		benchMode: benchMode,
	}
	cu := cleanup.Make(s.Cleanup)
	defer cu.Clean()

	// Create working directory.
	name := t.Name()
	if suffix != "" {
		name = name + "-" + suffix
	}
	wd, err := newWorkingDir(name)
	if err != nil {
		t.Fatalf("failed to create working directory: %v", err)
	}
	s.wd = wd

	if err := os.MkdirAll(s.root(), 0o777); err != nil {
		t.Fatalf("failed to create containerd root directory: %v", err)
	}

	// Set the runsc config.
	if err := newRunscConfig(s, shimArgsOverrides, runscArgsOverrides); err != nil {
		t.Fatalf("failed to create runsc config: %v", err)
	}

	if s.logFile, err = os.Create(filepath.Join(wd, "log")); err != nil {
		t.Fatalf("failed to create shim log file: %v", err)
	}

	// Start TTRPC event server on a short socket path under /tmp to prevent
	// "bind: invalid argument" unix socket length limit errors.
	eventWd, err := os.MkdirTemp("/tmp", "containerd-events-")
	if err != nil {
		t.Fatalf("failed to create temp dir for events: %v", err)
	}
	s.eventWd = eventWd
	s.eventSocket = filepath.Join(eventWd, "events.sock")

	if s.eventListener, err = net.Listen("unix", s.eventSocket); err != nil {
		t.Fatalf("failed to listen on events socket: %v", err)
	}

	server, err := ttrpc.NewServer()
	if err != nil {
		t.Fatalf("failed to create ttrpc server: %v", err)
	}
	s.eventServer = server

	s.eventsImpl = &dummyEventsServer{t: t, ch: make(chan any, 128)}
	events.RegisterEventsService(server, s.eventsImpl)

	go func() {
		if err := server.Serve(t.Context(), s.eventListener); !errors.Is(err, ttrpc.ErrServerClosed) {
			t.Errorf("events server failed: %v", err)
		}
	}()

	if clean := cu.Release(); !s.benchMode {
		t.Cleanup(clean)
	}
	return s
}

// NewMockContainerd creates a new MockContainerd.
func NewMockContainerd(t testing.TB, shimArgsOverrides, runscArgsOverrides map[string]any) *MockContainerd {
	return NewMockContainerdWithSuffix(t, "", shimArgsOverrides, runscArgsOverrides)
}

// NewMockContainerdForBenchmark creates a MockContainerd configured for low-overhead
// microbenchmarking (enabling shim pod grouping and GKE production flags while disabling debug
// logging, strace, and packet logging) with explicit per-iteration Cleanup() support.
func NewMockContainerdForBenchmark(b *testing.B, conf *config.Config) *MockContainerd {
	b.Helper()
	shimArgs := map[string]any{
		"grouping": true,
	}
	runscArgs := map[string]any{
		"allow-packet-socket-write": fmt.Sprintf("%t", conf.AllowPacketEndpointWrite),
		"allow-suid":                fmt.Sprintf("%t", conf.AllowSUID),
		"debug":                     fmt.Sprintf("%t", conf.Debug),
		"host-settings":             conf.HostSettings.String(),
		"net-raw":                   fmt.Sprintf("%t", conf.EnableRaw),
		"oci-seccomp":               fmt.Sprintf("%t", conf.OCISeccomp),
		"overlay2":                  conf.Overlay2.String(),
		"platform":                  conf.Platform,
		"systemd-cgroup":            fmt.Sprintf("%t", conf.SystemdCgroup),
		"watchdog-action":           conf.WatchdogAction,
	}
	return newMockContainerdWithSuffix(b, "", shimArgs, runscArgs, true /* benchMode */)
}

// WorkingDir returns the working directory of the mock containerd.
func (m *MockContainerd) WorkingDir() string {
	return m.wd
}

// Events returns all events received by the mock containerd.
func (m *MockContainerd) Events() []any {
	return m.eventsImpl.getEvents()
}

// ClearEvents clears the received events history.
func (m *MockContainerd) ClearEvents() {
	m.eventsImpl.clearEvents()
}

// root returns the root directory for containers.
func (m *MockContainerd) root() string {
	return filepath.Join(m.wd, "containers")
}

// StartShim launches the shim daemon and waits until it accepts connections.
// In benchmark mode, it disables debug logging.
func (m *MockContainerd) StartShim(t testing.TB, c *Container) error {
	shimBinary, err := GetShimPath()
	if err != nil {
		return fmt.Errorf("failed to find shim binary: %w", err)
	}

	// Like the events socket, this socket needs a short path.
	socket := filepath.Join(m.eventWd, "shim.sock")
	args := []string{
		"-namespace", Namespace,
		"-id", c.id,
		"-socket", socket,
		"-bundle", c.bundle,
	}
	if !m.benchMode {
		args = append(args, "-debug")
		t.Logf("starting shim binary: %s with args: %v", shimBinary, args)
	}
	cmd := exec.CommandContext(t.Context(), shimBinary, args...)
	cmd.Dir = m.wd
	cmd.Env = append(os.Environ(), "TTRPC_ADDRESS="+m.eventSocket)
	shim, conn, err := StartServer(cmd, m.logFile, socket)
	if err != nil {
		return err
	}
	m.shim = shim
	// The client closes conn when the shim exits.
	m.client = task.NewTTRPCTaskClient(ttrpc.NewClient(conn))
	return nil
}

// GetClient returns a client which can be used to send requests to the shim that StartShim started.
func (m *MockContainerd) GetClient(t testing.TB) task.TTRPCTaskService {
	t.Helper()
	if m.client == nil {
		t.Fatalf("the shim is not running")
	}
	return m.client
}

// NextEvent waits for the next event from the shim that StartShim started. It
// fails if the shim has exited and all events received from it were returned.
func (m *MockContainerd) NextEvent(ctx context.Context) (any, error) {
	select {
	case evt := <-m.eventsImpl.ch:
		return evt, nil
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-m.shim.exited:
		// The shim may have published events before it exited.
		select {
		case evt := <-m.eventsImpl.ch:
			return evt, nil
		default:
			return nil, m.shim.exitError()
		}
	}
}

// WaitForExit waits for a TaskExit event for containerID, and discards the events before it.
func (m *MockContainerd) WaitForExit(ctx context.Context, containerID string) error {
	for {
		evt, err := m.NextEvent(ctx)
		if err != nil {
			return fmt.Errorf("failed to wait for TaskExit for %s: %w", containerID, err)
		}
		if exitEvt, ok := evt.(*eventtypes.TaskExit); ok && exitEvt.ContainerID == containerID {
			return nil
		}
	}
}

// Cleanup stops the shim, closes the TTRPC server, and removes the temporary
// directories. It reports each failure as an error of the test.
func (m *MockContainerd) Cleanup() {
	m.t.Helper()
	var errs []error
	if m.client != nil {
		// The limit cannot cause a failure: Stop kills the shim in any case.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, _ = m.client.Shutdown(ctx, &task.ShutdownRequest{ID: "shutdown"})
		cancel()
		m.client = nil
	}
	if m.shim != nil {
		errs = append(errs, m.shim.Stop())
	}
	if m.eventServer != nil {
		errs = append(errs, m.eventServer.Close())
	}
	if m.eventListener != nil {
		// The server has closed the listener if it served it.
		if err := m.eventListener.Close(); !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if m.logFile != nil {
		errs = append(errs, m.logFile.Close())
	}
	errs = append(errs, os.RemoveAll(m.eventWd))
	if m.wd != "" {
		errs = append(errs, RemoveRoot(m.root()))
		// A test keeps its logs, which are in the working directory.
		if m.benchMode {
			errs = append(errs, os.RemoveAll(m.wd))
		}
	}
	if err := errors.Join(errs...); err != nil {
		m.t.Errorf("failed to clean up mock containerd: %v", err)
	}
}

func newRunscConfig(m *MockContainerd, shimArgsOverrides, runscArgsOverrides map[string]any) error {
	runscDebugPath := filepath.Join(m.WorkingDir(), "%ID%") + "/"
	runscPath, err := GetRunscPath()
	if err != nil {
		return fmt.Errorf("failed to find runsc binary: %v", err)
	}

	runscConfig := map[string]any{
		"debug":                   "true",
		"TESTONLY-unsafe-nonroot": "true",
		"platform":                "systrap",
		"network":                 "none",
	}
	for k, v := range runscArgsOverrides {
		runscConfig[k] = v
	}
	if runscConfig["debug"] == "true" {
		runscConfig["debug-log"] = runscDebugPath
	}

	config := map[string]any{
		"binary_name":  runscPath,
		"root":         m.root(),
		"runsc_config": runscConfig,
	}

	for k, v := range shimArgsOverrides {
		config[k] = v
	}

	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(config); err != nil {
		return fmt.Errorf("toml.Marshal failed: %v", err)
	}
	if err := os.WriteFile(RunscConfigPath(m.wd), buf.Bytes(), 0644); err != nil {
		return fmt.Errorf("os.WriteFile failed: %v", err)
	}
	return nil
}

// GetRuntimeOptions returns the runtime options for the shim.
func (m *MockContainerd) GetRuntimeOptions() (*anypb.Any, error) {
	opts := &runtimeoptions.Options{
		TypeUrl:    "io.containerd.runsc.v1.options",
		ConfigPath: RunscConfigPath(m.wd),
	}
	any, err := typeurl.MarshalAny(opts)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal runtime options: %v", err)
	}

	ret, err := typeurl.MarshalAnyToProto(any)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal runtime options to proto: %v", err)
	}
	return ret, nil
}

// RunscConfigPath returns the path to the runsc config file.
func RunscConfigPath(wd string) string {
	return filepath.Join(wd, "config.toml")
}

func newWorkingDir(name string) (string, error) {
	prefix := os.Getenv("TEST_UNDECLARED_OUTPUTS_DIR")
	if prefix == "" {
		prefix = testutil.TmpDir()
	}

	wd := filepath.Join(prefix, name)
	if err := os.MkdirAll(wd, 0o777); err != nil {
		return "", err
	}
	return wd, nil
}
