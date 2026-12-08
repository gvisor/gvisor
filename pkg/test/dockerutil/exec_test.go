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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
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

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestExecToCanceled(t *testing.T) {
	const wantStdout, wantStderr = "partial output", "warning"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1.43/containers/test/exec":
			fmt.Fprint(w, `{"Id":"test"}`)
		case "/v1.43/exec/test/start":
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Errorf("Hijack() failed: %v", err)
				return
			}
			defer conn.Close()
			fmt.Fprint(conn, "HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
			fmt.Fprint(stdcopy.NewStdWriter(conn, stdcopy.Stdout), wantStdout)
			fmt.Fprint(stdcopy.NewStdWriter(conn, stdcopy.Stderr), wantStderr)
			// The process runs until the client disconnects, which ends
			// the copy with or without an error.
			_, _ = io.Copy(io.Discard, conn)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	c, err := client.NewClientWithOpts(client.WithHost("tcp://"+server.Listener.Addr().String()), client.WithVersion("1.43"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var stdout, stderr bytes.Buffer
	err = (&Container{client: c, id: "test"}).ExecTo(ctx, &stdout, writerFunc(func(p []byte) (int, error) {
		defer cancel()
		return stderr.Write(p)
	}), ExecOpts{}, "test")
	if !errors.Is(err, context.Canceled) {
		t.Errorf("ExecTo() = %v, want %v", err, context.Canceled)
	}
	if got := stdout.String(); got != wantStdout {
		t.Errorf("stdout = %q, want %q", got, wantStdout)
	}
	if got := stderr.String(); got != wantStderr {
		t.Errorf("stderr = %q, want %q", got, wantStderr)
	}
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
