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
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/subcommands"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/container"
	"gvisor.dev/gvisor/runsc/flag"
	"gvisor.dev/gvisor/runsc/sandbox"
)

func TestValidateBlkioWeight(t *testing.T) {
	for _, tc := range []struct {
		name    string
		weight  int
		want    *uint16
		wantErr bool
	}{
		{name: "zero means unset", weight: 0, want: nil},
		{name: "minimum", weight: 10, want: u16Ptr(10)},
		{name: "middle", weight: 500, want: u16Ptr(500)},
		{name: "maximum", weight: 1000, want: u16Ptr(1000)},
		{name: "below range", weight: 1, wantErr: true},
		{name: "just below range", weight: 9, wantErr: true},
		{name: "just above range", weight: 1001, wantErr: true},
		{name: "above uint16 range wraps without validation", weight: 65546, wantErr: true},
		{name: "negative", weight: -1, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := validateBlkioWeight(tc.weight)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("validateBlkioWeight(%d) = %v, nil; want error", tc.weight, got)
				}
				if !strings.Contains(err.Error(), "blkio-weight must be between 10 and 1000") {
					t.Errorf("validateBlkioWeight(%d) error = %q; want range message", tc.weight, err)
				}
				if got != nil {
					t.Errorf("validateBlkioWeight(%d) = %v; want nil on error", tc.weight, *got)
				}
				return
			}
			if err != nil {
				t.Fatalf("validateBlkioWeight(%d): %v", tc.weight, err)
			}
			if tc.want == nil && got != nil {
				t.Errorf("validateBlkioWeight(%d) = %v; want nil (unset)", tc.weight, *got)
			}
			if tc.want != nil && (got == nil || *got != *tc.want) {
				t.Errorf("validateBlkioWeight(%d) = %v; want %d", tc.weight, got, *tc.want)
			}
		})
	}
}

// TestUpdatePreservesBlkioWeight exercises Update.Execute end-to-end (via a
// cached subcontainer) and verifies that the saved spec weight is preserved
// when --blkio-weight is omitted or set to zero, and replaced when it is set
// to a valid value.
func TestUpdatePreservesBlkioWeight(t *testing.T) {
	for _, tc := range []struct {
		name    string
		weight  int
		changed bool
		want    uint16
		wantErr bool
	}{
		{name: "omitted flag preserves existing weight", weight: 0, changed: false, want: 321},
		{name: "explicit zero preserves existing weight", weight: 0, changed: true, want: 321},
		{name: "explicit weight replaces existing weight", weight: 500, changed: true, want: 500},
		{name: "invalid weight is rejected", weight: 5, changed: true, want: 321, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rootDir := t.TempDir()
			const sbID = "sandbox"
			const cID = "container"

			spec := &specs.Spec{
				Linux: &specs.Linux{
					Resources: &specs.LinuxResources{
						BlockIO: &specs.LinuxBlockIO{Weight: u16Ptr(321)},
						CPU:     &specs.LinuxCPU{},
						Memory:  &specs.LinuxMemory{},
					},
				},
			}
			c := &container.Container{
				ID:      cID,
				Status:  container.Running,
				Spec:    spec,
				Sandbox: &sandbox.Sandbox{ID: sbID},
				Saver:   container.StateFile{RootDir: rootDir, ID: container.FullID{SandboxID: sbID, ContainerID: cID}},
			}
			state, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(rootDir, cID+"_sandbox:"+sbID+".state")
			if err := os.WriteFile(path, state, 0644); err != nil {
				t.Fatal(err)
			}
			loaded, err := container.Load(rootDir, container.FullID{SandboxID: sbID, ContainerID: cID}, container.LoadOpts{Exact: true, SkipCheck: true})
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			u := &Update{}
			u.cachedContainer = loaded
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			u.SetFlags(fs)
			args := []string{}
			if tc.changed {
				args = append(args, fmt.Sprintf("--blkio-weight=%d", tc.weight))
			}
			args = append(args, cID)
			if err := fs.Parse(args); err != nil {
				t.Fatalf("parse: %v", err)
			}
			status := u.Execute(context.Background(), fs, &config.Config{RootDir: rootDir})
			if tc.wantErr {
				if status == subcommands.ExitSuccess {
					t.Fatalf("Execute succeeded with blkio-weight %d; want error", tc.weight)
				}
				return
			}
			if status != subcommands.ExitSuccess {
				t.Fatalf("Execute failed with status %v for blkio-weight %d", status, tc.weight)
			}
			saved, err := container.Load(rootDir, container.FullID{SandboxID: sbID, ContainerID: cID}, container.LoadOpts{Exact: true, SkipCheck: true, ReadOnly: true})
			if err != nil {
				t.Fatalf("reload: %v", err)
			}
			got := saved.Spec.Linux.Resources.BlockIO.Weight
			if got == nil {
				t.Fatalf("saved weight is nil; want %d", tc.want)
			}
			if *got != tc.want {
				t.Errorf("saved weight = %d; want %d", *got, tc.want)
			}
		})
	}
}
