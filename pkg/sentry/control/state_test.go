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

package control

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/sentry/control/controlapi"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/state"
	"gvisor.dev/gvisor/pkg/sentry/watchdog"
	pkgstate "gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/state/statefile"
	"gvisor.dev/gvisor/pkg/state/wire"
	"gvisor.dev/gvisor/pkg/urpc"
)

func TestSaveGraphEngineOverride(t *testing.T) {
	prevEngine := pkgstate.GraphEngineEnabled()
	defer pkgstate.EnableGraphEngine(prevEngine)

	for _, tc := range []struct {
		name           string
		processDefault bool
		override       bool
	}{
		{
			name:           "override_wire_with_graph",
			processDefault: false,
			override:       true,
		},
		{
			name:           "override_graph_with_wire",
			processDefault: true,
			override:       false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkgstate.EnableGraphEngine(tc.processDefault)
			defer pkgstate.EnableGraphEngine(prevEngine)

			k, err := testutil.Boot()
			if err != nil {
				t.Fatalf("testutil.Boot() failed: %v", err)
			}
			defer k.Timekeeper().Destroy()
			k.GlobalInit().Release(k.SupervisorContext())
			k.TestOnlySetGlobalInit(nil)
			w := watchdog.New(k, watchdog.Opts{TaskTimeout: time.Minute})
			defer w.Stop()

			statePath := filepath.Join(t.TempDir(), "checkpoint.img")
			outFile, err := os.Create(statePath)
			if err != nil {
				t.Fatalf("os.Create(%s) failed: %v", statePath, err)
			}
			defer outFile.Close()

			override := tc.override
			opts := &controlapi.SaveOpts{
				FilePayload: urpc.FilePayload{
					Files: []*os.File{outFile},
				},
				Metadata:    statefile.CompressionLevelFlateBestSpeed.ToMetadata(),
				Resume:      true,
				GraphEngine: &override,
			}

			saveOpts, err := ConvertToStateSaveOpts(opts)
			if err != nil {
				t.Fatalf("ConvertToStateSaveOpts() failed: %v", err)
			}
			defer saveOpts.Close()
			if _, err := Save(k, w, saveOpts, &opts.ExecOpts, nil); err != nil {
				t.Fatalf("Save() failed: %v", err)
			}

			if got := pkgstate.GraphEngineEnabled(); got != tc.processDefault {
				t.Errorf("GraphEngineEnabled() after Save = %v, want preserved process default %v", got, tc.processDefault)
			}

			inFile, err := os.Open(statePath)
			if err != nil {
				t.Fatalf("os.Open(%s) failed: %v", statePath, err)
			}
			defer inFile.Close()
			rc, _, err := statefile.NewReader(inFile, nil)
			if err != nil {
				t.Fatalf("statefile.NewReader failed: %v", err)
			}
			defer rc.Close()

			hdr, err := pkgstate.ReadHeaderMode(&wire.Reader{Reader: rc})
			if err != nil {
				t.Fatalf("ReadHeaderMode failed: %v", err)
			}
			if !hdr.Object || hdr.Graph != tc.override {
				t.Errorf("saved header = %+v, want Object=true Graph=%v", hdr, tc.override)
			}
		})
	}
}

func TestSaveCudaPreparationError(t *testing.T) {
	cudaErr := errors.New("CUDA preparation failed")
	for _, tc := range []struct {
		name string
		tpu  bool
		hook bool
	}{
		{name: "none"},
		{name: "TPU", tpu: true},
		{name: "hook", hook: true},
		{name: "TPU and hook", tpu: true, hook: true},
	} {
		for _, safe := range []bool{false, true} {
			name := tc.name + "/unsafe"
			if safe {
				name = tc.name + "/safe"
			}
			t.Run(name, func(t *testing.T) {
				k, err := testutil.Boot()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(k.Timekeeper().Destroy)
				t.Cleanup(func() { k.GlobalInit().Release(k.SupervisorContext()) })
				prepareCuda := func(k *kernel.Kernel, _ *state.SaveOpts) (bool, error) {
					// Model stages completed before CUDA preparation. The
					// CUDA failure must preserve their cleanup obligation.
					if tc.tpu {
						k.AddStateToCheckpoint(tpuTasksStateKey, []*kernel.Task{{}})
					}
					if tc.hook {
						k.SaveRestoreExecConfig = &kernel.SaveRestoreExecConfig{}
					}
					return safe, cudaErr
				}
				resume, err := saveWithCudaPreparation(k, nil, &state.SaveOpts{Resume: true}, &controlapi.SaveRestoreExecOpts{}, nil, prepareCuda)
				if !errors.Is(err, cudaErr) {
					t.Fatalf("saveWithCudaPreparation() error = %v, want %v", err, cudaErr)
				}
				if want := safe && (tc.tpu || tc.hook); resume != want {
					t.Errorf("resume required = %t, want %t", resume, want)
				}
				if got := k.HasCheckpointState(tpuTasksStateKey); got != tc.tpu {
					t.Errorf("TPU preparation recorded = %t, want %t", got, tc.tpu)
				}
				if got := k.SaveRestoreExecConfig != nil; got != tc.hook {
					t.Errorf("hook preparation recorded = %t, want %t", got, tc.hook)
				}
			})
		}
	}
}
