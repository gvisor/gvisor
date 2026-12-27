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
				defer func() {
					for k.IsPaused() {
						k.Unpause()
					}
					clearDeferredPreSaveRollback(k)
				}()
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
			if !tc.prePaused {
				if got := k.PopCheckpointState(cudaCheckpointPathKey); got != nil {
					t.Errorf("PopCheckpointState(cudaCheckpointPathKey) = %v, want nil (preSaveCuda not undone)", got)
				}
				return
			}

			// While the external pause is still held, CUDA rollback stays deferred
			// and retrying Save is rejected until PostResume runs.
			retryBeforeSaveCalled := false
			saveOpts.BeforeSave = func() error {
				retryBeforeSaveCalled = true
				return nil
			}
			if err := Save(k, w, saveOpts, &opts.ExecOpts); err == nil {
				t.Fatalf("retry Save() while CUDA rollback is deferred succeeded, want error")
			}
			if retryBeforeSaveCalled {
				t.Fatalf("retry Save() reached BeforeSave while CUDA rollback is deferred")
			}

			k.Unpause()
			if err := PostResume(k, nil /* timeline */); err != nil {
				t.Fatalf("PostResume() failed: %v", err)
			}
			if got := k.PopCheckpointState(cudaCheckpointPathKey); got != nil {
				t.Errorf("PopCheckpointState(cudaCheckpointPathKey) after PostResume = %v, want nil", got)
			}
			afterResumeErr := errors.New("reached before-save after resume")
			saveOpts.BeforeSave = func() error {
				return afterResumeErr
			}
			if err := Save(k, w, saveOpts, &opts.ExecOpts); !errors.Is(err, afterResumeErr) {
				t.Fatalf("Save() after PostResume = %v, want %v", err, afterResumeErr)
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

		// First resume leaves one pause held; CUDA cleanup must stay deferred and
		// retrying Save while still paused must fail immediately.
		k.Unpause()
		if err := PostResume(k, nil /* timeline */); err != nil {
			t.Fatalf("intermediate PostResume() failed: %v", err)
		}
		if !k.IsPaused() {
			t.Fatalf("IsPaused() after first Unpause = false, want true")
		}
		retryBeforeSaveCalled := false
		saveOpts.BeforeSave = func() error {
			retryBeforeSaveCalled = true
			return nil
		}
		if err := Save(k, w, saveOpts, &opts.ExecOpts); err == nil {
			t.Fatalf("retry Save() after intermediate resume succeeded, want error")
		}
		if retryBeforeSaveCalled {
			t.Fatalf("retry Save() after intermediate resume reached BeforeSave")
		}

		// Final resume unpauses completely and cleans up deferred CUDA state.
		k.Unpause()
		if err := PostResume(k, nil /* timeline */); err != nil {
			t.Fatalf("final PostResume() failed: %v", err)
		}
		if got := k.PopCheckpointState(cudaCheckpointPathKey); got != nil {
			t.Errorf("PopCheckpointState(cudaCheckpointPathKey) after final PostResume = %v, want nil", got)
		}
		afterResumeErr := errors.New("reached before-save after final resume")
		saveOpts.BeforeSave = func() error {
			return afterResumeErr
		}
		if err := Save(k, w, saveOpts, &opts.ExecOpts); !errors.Is(err, afterResumeErr) {
			t.Fatalf("Save() after final PostResume = %v, want %v", err, afterResumeErr)
		}
	})

	t.Run("resume_associated_before_unpause_skips_post_resume_after_rollback", func(t *testing.T) {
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

		// Simulate Resume snapshotting the active checkpoint before Unpause,
		// unpausing, and then waiting while the failed checkpoint finishes its
		// synchronous rollback and removes its preSaveByKernel entry.
		wantErr := errors.New("rejected before save")
		var active *preSaveState
		saveOpts.BeforeSave = func() error {
			k.Pause()
			active = snapshotPreSave(k)
			k.Unpause()
			return wantErr
		}

		err = Save(k, w, saveOpts, &opts.ExecOpts)
		if !errors.Is(err, wantErr) {
			t.Fatalf("Save() = %v, want %v", err, wantErr)
		}
		if active == nil {
			t.Fatalf("snapshotPreSave() during BeforeSave = nil, want active preSaveState")
		}
		// Seed a sentinel CUDA state to verify postResume returns early without
		// running PostResume a second time.
		k.AddStateToCheckpoint(cudaCheckpointPathKey, "/nonexistent/cuda-checkpoint")
		if err := postResume(k, nil /* timeline */, active); err != nil {
			t.Fatalf("postResume() = %v, want nil", err)
		}
		if got := k.PopCheckpointState(cudaCheckpointPathKey); got == nil {
			t.Errorf("postResume() unexpectedly ran PostResume after checkpoint rollback completed")
		}
	})

	t.Run("post_resume_checks_rolled_back_atomically_with_registry", func(t *testing.T) {
		k, err := testutil.Boot()
		if err != nil {
			t.Fatalf("testutil.Boot() failed: %v", err)
		}
		defer k.Timekeeper().Destroy()
		k.GlobalInit().Release(k.SupervisorContext())
		k.TestOnlySetGlobalInit(nil)

		ps := &preSaveState{
			k:     k,
			phase: preSaveRollingBack,
			done:  make(chan struct{}),
		}
		preSaveMu.Lock()
		preSaveByKernel[k] = ps
		preSaveMu.Unlock()

		k.AddStateToCheckpoint(cudaCheckpointPathKey, "/nonexistent/cuda-checkpoint")
		done := make(chan error, 1)
		preSaveMu.Lock()
		go func() {
			done <- postResume(k, nil /* timeline */, ps)
		}()
		// Finish rollback and delete the registry entry atomically under
		// preSaveMu; postResume must observe ps.rolledBack under the same lock
		// as the registry lookup and skip normal PostResume.
		ps.rolledBack = true
		delete(preSaveByKernel, k)
		close(ps.done)
		preSaveMu.Unlock()

		if err := <-done; err != nil {
			t.Fatalf("postResume() = %v, want nil", err)
		}
		if got := k.PopCheckpointState(cudaCheckpointPathKey); got == nil {
			t.Errorf("postResume() unexpectedly ran normal post-resume after concurrent rollback")
		}
	})
}
