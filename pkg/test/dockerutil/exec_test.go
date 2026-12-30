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

package dockerutil

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/docker/docker/client"
	"github.com/docker/docker/pkg/stdcopy"
)

func TestWaitExitStatusBeforeStart(t *testing.T) {
	for _, tc := range []struct {
		name     string
		pid      int
		exitCode int
	}{
		{name: "failure", pid: 123, exitCode: 1},
		{name: "success", pid: 123},
		{name: "failed_start", exitCode: 126},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/v1.43/exec/test/json" {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if calls.Add(1) == 1 {
					// This is Docker's response between attach and process startup.
					// Exercise the real client's decoding of a null exit code.
					fmt.Fprint(w, `{"Running":false,"Pid":0,"ExitCode":null}`)
					return
				}
				fmt.Fprintf(w, `{"Running":false,"Pid":%d,"ExitCode":%d}`, tc.pid, tc.exitCode)
			}))
			defer server.Close()
			c, err := client.NewClientWithOpts(client.WithHost(server.URL), client.WithVersion("1.43"))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			p := Process{container: &Container{client: c}, execid: "test"}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if got, err := p.WaitExitStatus(ctx); err != nil || got != tc.exitCode {
				t.Fatalf("WaitExitStatus() = %d, %v; want %d, nil", got, err, tc.exitCode)
			}
		})
	}
}

const upgradeResponse = "HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n"

// newExecContainer returns a container whose daemon creates an exec and passes
// the connection of the request that starts it to start.
func newExecContainer(t *testing.T, start func(net.Conn)) *Container {
	t.Helper()
	serve := func(conn net.Conn) {
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			t.Errorf("reading a request failed: %v", err)
			return
		}
		if _, err := io.Copy(io.Discard, req.Body); err != nil {
			t.Errorf("reading the body of %s failed: %v", req.URL.Path, err)
			return
		}
		switch req.URL.Path {
		case "/v1.43/containers/test/exec":
			fmt.Fprint(conn, "HTTP/1.1 201 Created\r\nConnection: close\r\n\r\n"+`{"Id":"test"}`)
		case "/v1.43/exec/test/start":
			start(conn)
		default:
			t.Errorf("unexpected request: %s %s", req.Method, req.URL.Path)
		}
	}
	c, err := client.NewClientWithOpts(
		client.WithVersion("1.43"),
		// synctest can tell that a goroutine is blocked on a pipe, but not
		// that it is blocked on a socket.
		client.WithDialContext(func(context.Context, string, string) (net.Conn, error) {
			clientConn, serverConn := net.Pipe()
			go serve(serverConn)
			return clientConn, nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	})
	return &Container{client: c, id: "test"}
}

func TestExecToCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const wantStdout, wantStderr = "partial output", "warning"
		exit := make(chan struct{})
		c := newExecContainer(t, func(conn net.Conn) {
			fmt.Fprint(conn, upgradeResponse)
			fmt.Fprint(stdcopy.NewStdWriter(conn, stdcopy.Stdout), wantStdout)
			fmt.Fprint(stdcopy.NewStdWriter(conn, stdcopy.Stderr), wantStderr)
			<-exit
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var stdout, stderr bytes.Buffer
		done := make(chan error, 1)
		go func() { done <- c.ExecTo(ctx, &stdout, &stderr, ExecOpts{}, "test") }()

		synctest.Wait()
		if got := stdout.String(); got != wantStdout {
			t.Errorf("stdout = %q, want %q", got, wantStdout)
		}
		if got := stderr.String(); got != wantStderr {
			t.Errorf("stderr = %q, want %q", got, wantStderr)
		}

		cancel()
		synctest.Wait()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("ExecTo() = %v, want %v", err, context.Canceled)
			}
		default:
			t.Error("ExecTo() did not return after its context ended")
		}
		close(exit)
	})
}

func TestExecToCanceledDuringAttach(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		answer := make(chan struct{})
		closed := make(chan struct{})
		c := newExecContainer(t, func(conn net.Conn) {
			<-answer
			fmt.Fprint(conn, upgradeResponse)
			// The client sends nothing, so this ends when it disconnects.
			if n, err := io.Copy(io.Discard, conn); n != 0 || err != nil {
				t.Errorf("reading from the client = %d, %v, want 0, nil", n, err)
			}
			close(closed)
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- c.ExecTo(ctx, io.Discard, io.Discard, ExecOpts{}, "test") }()

		synctest.Wait()
		cancel()
		synctest.Wait()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("ExecTo() = %v, want %v", err, context.Canceled)
			}
		default:
			t.Error("ExecTo() did not return after its context ended")
		}

		close(answer)
		synctest.Wait()
		select {
		case <-closed:
		default:
			t.Error("the connection stayed open after ExecTo() returned")
		}
	})
}

func TestExecToWriteError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newExecContainer(t, func(conn net.Conn) {
			fmt.Fprint(conn, upgradeResponse)
			fmt.Fprint(stdcopy.NewStdWriter(conn, stdcopy.Stdout), "output")
			// The process runs until the client disconnects.
			if n, err := io.Copy(io.Discard, conn); n != 0 || err != nil {
				t.Errorf("reading from the client = %d, %v, want 0, nil", n, err)
			}
		})
		wantErr := errors.New("write failed")
		stdoutReader, stdout := io.Pipe()
		stdoutReader.CloseWithError(wantErr)
		if err := c.ExecTo(t.Context(), stdout, io.Discard, ExecOpts{}, "test"); !errors.Is(err, wantErr) {
			t.Errorf("ExecTo() = %v, want %v", err, wantErr)
		}
	})
}

func TestCopyFilesError(t *testing.T) {
	c := Container{Name: "copy-input-error", logger: t}
	t.Cleanup(func() {
		for _, cleanup := range c.cleanups {
			cleanup()
		}
	})
	source := filepath.Join(t.TempDir(), "missing")
	var opts RunOpts
	if err := c.CopyFiles(&opts, "/inputs", source); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("CopyFiles(%q): got %v, want %v", source, err, fs.ErrNotExist)
	}
}
