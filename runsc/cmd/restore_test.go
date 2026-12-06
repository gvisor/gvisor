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

package cmd

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/google/subcommands"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/flag"
)

// TestRestoreLazyRequiresBackground checks that lazy page loading is rejected
// without background restore.
func TestRestoreLazyRequiresBackground(t *testing.T) {
	f := flag.NewFlagSet("test", flag.ContinueOnError)
	r := Restore{}
	r.SetFlags(f)
	if err := f.Parse([]string{"--image-path=/nonexistent", "--background=false", "--background-load=lazy", "test-container"}); err != nil {
		t.Fatalf("Parse: %v", err)
	}

	// Capture the error message written to stderr.
	oldStderr := os.Stderr
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stderr = write
	var ws unix.WaitStatus
	status := r.Execute(context.Background(), f, &config.Config{}, &ws)
	write.Close()
	os.Stderr = oldStderr
	msg, err := io.ReadAll(read)
	read.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}

	if status != subcommands.ExitFailure {
		t.Fatalf("Execute got status %v, want ExitFailure", status)
	}
	if !strings.Contains(string(msg), "background-load=lazy requires background") {
		t.Errorf("Execute got message %q, want background-load=lazy requires background", msg)
	}
}
