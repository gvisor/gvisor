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

package strace

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestLogLines(t *testing.T) {
	err := errors.New("bad")
	for n := range enterFormats {
		var output []string
		for i := range n {
			output = append(output, fmt.Sprintf("a%d", i))
		}
		args := strings.Join(output, ", ")

		format, v := enterLog("task", "sys", output)
		if got, want := fmt.Sprintf(format, v...), "task E sys("+args+")"; got != want {
			t.Errorf("enterLog with %d arguments gives %q, want %q", n, got, want)
		}
		format, v = exitLog("task", "sys", output, 1500*time.Millisecond, 26, nil, 0)
		if got, want := fmt.Sprintf(format, v...), "task X sys("+args+") = 26 (0x1a) (1.5s)"; got != want {
			t.Errorf("exitLog with %d arguments gives %q, want %q", n, got, want)
		}
		format, v = exitLog("task", "sys", output, 2*time.Microsecond, 26, err, 9)
		if got, want := fmt.Sprintf(format, v...), "task X sys("+args+") = -1 errno=9 (bad) (2µs)"; got != want {
			t.Errorf("exitLog with %d arguments and an error gives %q, want %q", n, got, want)
		}
	}
}
