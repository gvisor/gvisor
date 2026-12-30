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
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/containerd/console"
	runc "github.com/containerd/go-runc"
	"gvisor.dev/gvisor/pkg/shim/v1/runsccmd"
)

// InternalErrorCode is the exit status reported when the shim cannot
// determine the real exit status of a process, e.g. because `runsc wait`
// failed after the sandbox died.
const InternalErrorCode = 128

const bufferSize = 32

// ExitCh is the exit events channel for containers and exec processes
// inside the sandbox.
var ExitCh = make(chan Exit, bufferSize)

// TODO(mlaventure): move to runc package?
func getLastRuntimeError(r *runsccmd.Runsc) (string, error) {
	if r.Log == "" {
		return "", nil
	}

	f, err := os.OpenFile(r.Log, os.O_RDONLY, 0400)
	if err != nil {
		return "", err
	}
	defer f.Close()

	var (
		errMsg string
		log    struct {
			Level string
			Msg   string
			Time  time.Time
		}
	)

	dec := json.NewDecoder(f)
	for err = nil; err == nil; {
		if err = dec.Decode(&log); err != nil && err != io.EOF {
			return "", err
		}
		if log.Level == "error" {
			errMsg = strings.TrimSpace(log.Msg)
		}
	}

	return errMsg, nil
}

func hasNoIO(r *CreateConfig) bool {
	return r.Stdin == "" && r.Stdout == "" && r.Stderr == ""
}

// receiveMaster waits for the OCI runtime to send the pty master over socket.
//
// runc.Socket.ReceiveMaster blocks in Accept() and takes no context, so if the
// runtime exits without connecting to the socket (e.g. --console-socket was
// passed for a spec without process.terminal), it would block forever. Close
// the socket when ctx is done to unblock it.
func receiveMaster(ctx context.Context, socket *runc.Socket) (console.Console, error) {
	type result struct {
		console console.Console
		err     error
	}
	path := socket.Path()
	ch := make(chan result, 1)
	go func() {
		c, err := socket.ReceiveMaster()
		ch <- result{c, err}
	}()

	select {
	case r := <-ch:
		return r.console, r.err
	case <-ctx.Done():
		socket.Close()
		// Closing the socket stops Accept but not a read on an accepted
		// connection, so don't wait for the receiver. Close any master that
		// arrives late.
		go func() {
			if r := <-ch; r.err == nil {
				r.console.Close()
			}
		}()
		return nil, fmt.Errorf("stopped waiting for the OCI runtime to send the pty master on console socket %q: %w", path, context.Cause(ctx))
	}
}
