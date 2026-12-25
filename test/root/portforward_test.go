// Copyright 2023 The gVisor Authors.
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

// Package portforward_test holds a docker test for port forward. It is separate
// from other root tests so that both hostinet and netstack can be tested in
// one Makefile target.
package portforward_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/moby/sys/capability"

	"gvisor.dev/gvisor/pkg/test/dockerutil"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/flag"
	"gvisor.dev/gvisor/runsc/specutils"
)

// LINT.IfChange(ready)

// readyPrefix comes before the local port in the message that port-forward
// prints when it listens.
const readyPrefix = "Forwarding local port "

// LINT.ThenChange(../../runsc/cmd/portforward.go:ready)

func TestPortForwardLocalMode(t *testing.T) {
	ctx := t.Context()
	server := dockerutil.MakeContainer(ctx, t)
	defer server.CleanUp(ctx)

	redisPort := 6379
	if err := server.Spawn(ctx, dockerutil.RunOpts{
		Image: "basic/redis",
	}); err != nil {
		t.Fatalf("failed to create redis server: %v", err)
	}

	if err := waitForReply(ctx, server, "PONG", "redis-cli", "--raw", "-p", fmt.Sprint(redisPort), "PING"); err != nil {
		t.Fatalf("failed to wait for redis server to be up: %v", err)
	}

	rootDir, err := server.RootDirectory()
	if err != nil {
		t.Fatal(err)
	}
	argsForPort := func(port int) []string {
		return []string{"-root", rootDir, "port-forward", server.ID(), fmt.Sprintf("%d:%d", port, redisPort)}
	}
	t.Run("PortInUse", func(t *testing.T) {
		l, err := net.Listen("tcp", ":0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		port := l.Addr().(*net.TCPAddr).Port
		stdout, err := exec.CommandContext(ctx, specutils.ExePath, argsForPort(port)...).Output()
		if ctx.Err() != nil {
			t.Fatalf("port-forward did not exit before timeout: %v", ctx.Err())
		}
		exitErr, ok := err.(*exec.ExitError)
		if !ok || exitErr.ExitCode() <= 0 {
			t.Fatalf("port-forward returned %v, want nonzero exit status; stdout: %q", err, stdout)
		}
		if !bytes.Contains(exitErr.Stderr, []byte("bind: address already in use")) {
			t.Errorf("stderr = %q, want a bind error", exitErr.Stderr)
		}
		if bytes.Contains(stdout, []byte(readyPrefix)) {
			t.Errorf("unexpected readiness message on stdout: %q", stdout)
		}
	})

	// Cleanups do not run if the test binary times out. Pdeathsig kills
	// port-forward then. The kernel sends it when the thread that started the
	// process exits, so keep that thread.
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)
	pf := exec.CommandContext(ctx, specutils.ExePath, argsForPort(0)...)
	pf.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	pf.Stderr = os.Stderr
	pfStdout, err := pf.StdoutPipe()
	if err != nil {
		t.Fatalf("failed to create stdout pipe: %v", err)
	}
	if err := pf.Start(); err != nil {
		t.Fatalf("failed to start port-forward: %v", err)
	}
	t.Cleanup(func() {
		if pf.ProcessState != nil {
			return // Wait has reaped the process.
		}
		// ctx is canceled before cleanups run, which kills the process.
		t.Logf("port-forward stopped by cleanup: %v", pf.Wait())
	})
	pfOutput := bufio.NewReader(pfStdout)
	ready, err := pfOutput.ReadString('\n')
	if err != nil {
		t.Fatalf("port-forward did not become ready: %v; stdout: %q", errors.Join(err, pf.Wait()), ready)
	}
	var localPort uint16
	if _, err := fmt.Sscanf(ready, readyPrefix+"%d to", &localPort); err != nil {
		t.Fatalf("failed to parse readiness message %q: %v", ready, err)
	}
	if localPort == 0 {
		t.Fatalf("readiness message %q has port 0, want the port of the listener", ready)
	}

	client := dockerutil.MakeNativeContainer(ctx, t)
	defer client.CleanUp(ctx)

	out, err := client.Run(ctx, dockerutil.RunOpts{
		Image:       "basic/redis",
		NetworkMode: "host",
	}, "redis-cli", "--verbose", "-p", fmt.Sprintf("%d", localPort), "-i", "1", "-r", "5", "ping")

	if err != nil {
		t.Fatalf("failed to run client: %v out: %s", err, out)
	}

	if !strings.Contains(out, "PONG") {
		t.Fatalf("could not reach redis server: %s", out)
	}

	// port-forward exits when the container stops.
	if err := server.Kill(ctx); err != nil {
		t.Fatalf("failed to kill redis server: %v", err)
	}
	// Wait closes the pipe, so read all output first.
	output, err := io.ReadAll(pfOutput)
	if err := errors.Join(err, pf.Wait()); err != nil {
		t.Fatalf("port-forward failed after the container stopped: %v; stdout: %q", err, output)
	}
}

func TestPortForwardStreamMode(t *testing.T) {
	ctx := t.Context()
	sockAddrDir, err := os.MkdirTemp("", "temp-")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(sockAddrDir)
	sockAddr := path.Join(sockAddrDir, "echo.sock")

	server := dockerutil.MakeContainer(ctx, t)
	defer server.CleanUp(ctx)

	nginxPort := 80
	if err := server.Spawn(ctx, dockerutil.RunOpts{
		Image: "basic/nginx",
	}); err != nil {
		t.Fatalf("failed to create nginx server: %v", err)
	}

	url := fmt.Sprintf("http://127.0.0.1:%d/", nginxPort)
	if err := waitForReply(ctx, server, "200", "curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", url); err != nil {
		t.Fatalf("failed to wait for nginx server to be up: %v", err)
	}

	socket, err := net.Listen("unix", sockAddr)
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer socket.Close()

	if out, err := portForwardStream(ctx, server, sockAddr, nginxPort); err != nil {
		t.Fatalf("port-forward failed: %v out: %s", err, out)
	}

	conn, err := socket.Accept()
	if err != nil {
		t.Fatalf("failed to accept: %v", err)
	}
	defer conn.Close()

	const getMsg = "GET / HTTP/1.0\r\n\r\n"
	if n, err := io.Copy(conn, bytes.NewBufferString(getMsg)); err != nil {
		t.Fatalf("failed to copy: %v n: %d", err, n)
	}

	buf, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("failed to read: %v out: %s", err, string(buf))
	}

	const want = "Thank you for using nginx."
	if !strings.Contains(string(buf), want) {
		t.Fatalf("could not find %q in output: %s", want, string(buf))
	}

	// Stream mode must reject port 0 before it opens the UDS or forwards to
	// the sandbox. Port validation happens before the socket is opened, so
	// this path does not need to exist.
	zeroSockAddr := path.Join(sockAddrDir, "zero-port.sock")
	zeroOut, err := portForwardStream(ctx, server, zeroSockAddr, 0)
	if exitErr, ok := errors.AsType[*exec.ExitError](err); !ok || exitErr.ExitCode() <= 0 {
		t.Fatalf("port-forward to port 0 returned %v, want nonzero exit status; out: %s", err, zeroOut)
	}
	// LINT.IfChange(zero_port)
	if !bytes.Contains(zeroOut, []byte("invalid port 0")) {
		t.Fatalf("port-forward output does not report an invalid port; out: %s", zeroOut)
	}
	// LINT.ThenChange(../../runsc/cmd/portforward.go:zero_port)
	if bytes.Contains(zeroOut, []byte("connection refused")) {
		t.Fatalf("port 0 was forwarded to the sandbox; out: %s", zeroOut)
	}
}

func waitForReply(ctx context.Context, server *dockerutil.Container, want string, command ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return testutil.PollContext(ctx, func() error {
		out, err := server.Exec(ctx, dockerutil.ExecOpts{}, command...)
		if err != nil {
			return fmt.Errorf("%s: %w: %s", command[0], err, out)
		}
		if got := strings.TrimSpace(out); got != want {
			return fmt.Errorf("%s returned %q, want %q", command[0], got, want)
		}
		return nil
	})
}

// portForwardStream runs port-forward in stream mode until it exits, and returns
// its stdout and stderr.
func portForwardStream(
	ctx context.Context,
	c *dockerutil.Container,
	uds string,
	containerPort int,
) ([]byte, error) {
	rootDir, err := c.RootDirectory()
	if err != nil {
		return nil, err
	}
	args := []string{"-root", rootDir, "-alsologtostderr", "port-forward", "-stream", uds, c.ID(), fmt.Sprint(containerPort)}
	return exec.CommandContext(ctx, specutils.ExePath, args...).CombinedOutput()
}

func TestMain(m *testing.M) {
	config.RegisterFlags(flag.CommandLine)
	if !flag.CommandLine.Parsed() {
		flag.Parse()
	}

	if !specutils.HasCapabilities(capability.CAP_SYS_ADMIN, capability.CAP_DAC_OVERRIDE) {
		fmt.Println("Test requires sysadmin privileges to run. Try again with sudo.")
		os.Exit(1)
	}

	dockerutil.EnsureSupportedDockerVersion()

	// Configure exe for tests.
	path, err := dockerutil.RuntimePath()
	if err != nil {
		panic(err.Error())
	}
	specutils.ExePath = path

	os.Exit(m.Run())
}
