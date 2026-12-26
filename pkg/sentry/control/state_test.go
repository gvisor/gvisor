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
			if err := Save(k, w, saveOpts, &opts.ExecOpts); err != nil {
				t.Fatalf("Save() failed: %v", err)
			}
			if err := PostResume(k, nil /* timeline */); err != nil {
				t.Fatalf("PostResume() failed: %v", err)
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

func TestSaveBeforeSaveFailureUndoesPreSave(t *testing.T) {
	for _, tc := range []struct {
		name      string
		prePaused bool
		resume    bool
	}{
		{
			name:      "running_no_resume",
			prePaused: false,
			resume:    false,
		},
		{
			name:      "paused_with_resume",
			prePaused: true,
			resume:    true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, err := testutil.Boot()
			if err != nil {
				t.Fatalf("testutil.Boot() failed: %v", err)
			}
			defer k.Timekeeper().Destroy()
			k.GlobalInit().Release(k.SupervisorContext())
			k.TestOnlySetGlobalInit(nil)
			w := watchdog.New(k, watchdog.Opts{TaskTimeout: time.Minute})
			defer w.Stop()

			if tc.prePaused {
				k.Pause()
				defer k.Unpause()
			}

			statePath := filepath.Join(t.TempDir(), "checkpoint.img")
			outFile, err := os.Create(statePath)
			if err != nil {
				t.Fatalf("os.Create(%s) failed: %v", statePath, err)
			}
			defer outFile.Close()

			opts := &controlapi.SaveOpts{
				FilePayload: urpc.FilePayload{
					Files: []*os.File{outFile},
				},
				Resume:             tc.resume,
				CudaCheckpointPath: "/bin/true",
			}
			saveOpts, err := ConvertToStateSaveOpts(opts)
			if err != nil {
				t.Fatalf("ConvertToStateSaveOpts() failed: %v", err)
			}
			defer saveOpts.Close()

			wantErr := errors.New("rejected before save")
			afterSaveCalled := false
			saveOpts.BeforeSave = func() error {
				if !k.IsPaused() {
					t.Errorf("BeforeSave() called while kernel is not paused")
				}
				return wantErr
			}
			saveOpts.AfterSave = func(bool) {
				afterSaveCalled = true
			}

			err = Save(k, w, saveOpts, &opts.ExecOpts)
			if !errors.Is(err, wantErr) {
				t.Fatalf("Save() = %v, want %v", err, wantErr)
			}
			if afterSaveCalled {
				t.Errorf("AfterSave() was called after BeforeSave() failed")
			}
			if k.TaskSet().IsExiting() {
				t.Errorf("TaskSet().IsExiting() = true after rejected save, want false")
			}
			if got := k.IsPaused(); got != tc.prePaused {
				t.Errorf("IsPaused() after rejected save = %v, want %v", got, tc.prePaused)
			}
			if got := k.PopCheckpointState(cudaCheckpointPathKey); got != nil {
				t.Errorf("PopCheckpointState(cudaCheckpointPathKey) = %v, want nil (preSaveCuda not undone)", got)
			}
		})
	}

	t.Run("nested_pause_defers_cuda_to_post_resume", func(t *testing.T) {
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

		opts := &controlapi.SaveOpts{
			FilePayload: urpc.FilePayload{
				Files: []*os.File{outFile},
			},
			Resume:             false,
			CudaCheckpointPath: "/bin/true",
		}
		saveOpts, err := ConvertToStateSaveOpts(opts)
		if err != nil {
			t.Fatalf("ConvertToStateSaveOpts() failed: %v", err)
		}
		defer saveOpts.Close()

		wantErr := errors.New("rejected while double paused")
		saveOpts.BeforeSave = func() error {
			k.Pause()
			k.Pause()
			return wantErr
		}

		err = Save(k, w, saveOpts, &opts.ExecOpts)
		if !errors.Is(err, wantErr) {
			t.Fatalf("Save() = %v, want %v", err, wantErr)
		}
		if !k.IsPaused() {
			t.Fatalf("IsPaused() after rejected save = false, want true")
		}

		// First resume leaves one pause held; CUDA cleanup must stay deferred.
		k.Unpause()
		if err := PostResume(k, nil /* timeline */); err != nil {
			t.Fatalf("intermediate PostResume() failed: %v", err)
		}
		if !k.IsPaused() {
			t.Fatalf("IsPaused() after first Unpause = false, want true")
		}

		// Final resume unpauses completely and cleans up deferred CUDA state.
		k.Unpause()
		if err := PostResume(k, nil /* timeline */); err != nil {
			t.Fatalf("final PostResume() failed: %v", err)
		}
		if got := k.PopCheckpointState(cudaCheckpointPathKey); got != nil {
			t.Errorf("PopCheckpointState(cudaCheckpointPathKey) after final PostResume = %v, want nil", got)
		}
	})
}
