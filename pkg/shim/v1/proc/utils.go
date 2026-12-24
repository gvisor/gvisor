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
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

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

// lastRuntimeError returns the last error in the log of r as an error, or nil if
// there is none. If the log cannot be read, it returns the reason. The result
// wraps no other error: callers join it with the error of a runsc command, and
// a missing log must not look like a missing runsc.
//
// TODO(mlaventure): move to runc package?
func lastRuntimeError(r *runsccmd.Runsc) error {
	if r.Log == "" {
		return nil
	}

	f, err := os.OpenFile(r.Log, os.O_RDONLY, 0400)
	if err != nil {
		return fmt.Errorf("open runsc log: %v", err)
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
			return fmt.Errorf("decode runsc log %s: %v", r.Log, err)
		}
		if log.Level == "error" {
			errMsg = strings.TrimSpace(log.Msg)
		}
	}

	if errMsg == "" {
		return nil
	}
	return fmt.Errorf("last error in runsc log: %s", errMsg)
}

func hasNoIO(r *CreateConfig) bool {
	return r.Stdin == "" && r.Stdout == "" && r.Stderr == ""
}
