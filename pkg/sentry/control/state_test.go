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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/sentry/control/controlapi"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/watchdog"
	pkgstate "gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/state/statefile"
	"gvisor.dev/gvisor/pkg/state/wire"
	"gvisor.dev/gvisor/pkg/timing"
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

func bootSaveTestKernel(t *testing.T) (*kernel.Kernel, *watchdog.Watchdog, *Lifecycle) {
	t.Helper()
	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("testutil.Boot() failed: %v", err)
	}
	t.Cleanup(func() { k.Timekeeper().Destroy() })
	k.GlobalInit().Release(k.SupervisorContext())
	k.TestOnlySetGlobalInit(nil)
	w := watchdog.New(k, watchdog.Opts{TaskTimeout: time.Minute})
	t.Cleanup(w.Stop)
	return k, w, &Lifecycle{Kernel: k}
}

func mustPause(t *testing.T, l *Lifecycle) {
	t.Helper()
	if err := l.Pause(&ContainerArgs{}, &struct{}{}); err != nil {
		t.Fatalf("Lifecycle.Pause() failed: %v", err)
	}
}

func mustResume(t *testing.T, l *Lifecycle) {
	t.Helper()
	if err := l.Resume(&ContainerArgs{}, &struct{}{}); err != nil {
		t.Fatalf("Lifecycle.Resume() failed: %v", err)
	}
}

func waitForPausedPostResume(k *kernel.Kernel) {
	for {
		ch, err := k.WatchPostResumePaused()
		if err != nil {
			return
		}
		<-ch
	}
}

// saveKernelForTest saves k with Resume=true and cudaCheckpointPath. With no
// CUDA tasks in the minimal test kernel, preSaveCuda stashes the CUDA
// checkpoint keys without exec'ing a binary, and postResumeCuda pops them.
func saveKernelForTest(t *testing.T, k *kernel.Kernel, w *watchdog.Watchdog, cudaCheckpointPath string, readOnly bool) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "checkpoint.img")
	var (
		f   *os.File
		err error
	)
	if readOnly {
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatalf("os.WriteFile() failed: %v", err)
		}
		f, err = os.Open(path)
	} else {
		f, err = os.Create(path)
	}
	if err != nil {
		t.Fatalf("open %q failed: %v", path, err)
	}
	defer f.Close()

	opts := &controlapi.SaveOpts{
		FilePayload:        urpc.FilePayload{Files: []*os.File{f}},
		Metadata:           statefile.CompressionLevelNone.ToMetadata(),
		Resume:             true,
		CudaCheckpointPath: cudaCheckpointPath,
	}
	saveOpts, err := ConvertToStateSaveOpts(opts)
	if err != nil {
		t.Fatalf("ConvertToStateSaveOpts() failed: %v", err)
	}
	defer saveOpts.Close()
	return Save(k, w, saveOpts, &opts.ExecOpts)
}

func stashTestCudaKeys(k *kernel.Kernel, path string) {
	k.AddStateToCheckpoint(cudaCheckpointPathKey, path)
	k.AddStateToCheckpoint(cudaCheckpointSequentialKey, false)
	k.AddStateToCheckpoint(cudaProcsKey, ([]*kernel.ThreadGroup)(nil))
}

func popTestCudaPath(k *kernel.Kernel) any {
	path := k.PopCheckpointState(cudaCheckpointPathKey)
	k.PopCheckpointState(cudaCheckpointSequentialKey)
	k.PopCheckpointState(cudaProcsKey)
	return path
}

func TestLifecycleResumeRunsDeferredPostResume(t *testing.T) {
	k, w, l := bootSaveTestKernel(t)

	mustPause(t, l)
	if err := saveKernelForTest(t, k, w, "/usr/bin/cuda-checkpoint", false /* readOnly */); err != nil {
		t.Fatalf("Save() failed: %v", err)
	}
	if err := PostResume(k, nil /* timeline */); err != nil {
		t.Fatalf("PostResume() failed: %v", err)
	}
	if !k.IsPaused() || !k.HasCheckpointState(cudaCheckpointPathKey) {
		t.Fatalf("after paused Save: IsPaused=%v HasKey=%v, want true/true", k.IsPaused(), k.HasCheckpointState(cudaCheckpointPathKey))
	}

	// Nested Pause/Resume must keep PostResume deferred until the final Resume.
	mustPause(t, l)
	mustResume(t, l)
	if !k.IsPaused() || !k.HasCheckpointState(cudaCheckpointPathKey) {
		t.Fatalf("after inner Resume: IsPaused=%v HasKey=%v, want true/true", k.IsPaused(), k.HasCheckpointState(cudaCheckpointPathKey))
	}

	mustResume(t, l)
	if k.IsPaused() || k.HasCheckpointState(cudaCheckpointPathKey) {
		t.Fatalf("after final Resume: IsPaused=%v HasKey=%v, want false/false", k.IsPaused(), k.HasCheckpointState(cudaCheckpointPathKey))
	}

	// Subsequent Pause/Resume (including nested UnpauseWithPostResume as in
	// runsc's containerManager.Resume and direct PostResume without a save)
	// must neither arm nor run PostResume.
	stashTestCudaKeys(k, "/usr/bin/cuda-checkpoint")
	mustPause(t, l)
	k.Pause()
	if err := k.UnpauseWithPostResume(); err != nil {
		t.Fatalf("nested UnpauseWithPostResume() failed: %v", err)
	}
	if err := PostResume(k, nil /* timeline */); err != nil {
		t.Fatalf("nested PostResume() failed: %v", err)
	}
	mustResume(t, l)
	if got := popTestCudaPath(k); got != "/usr/bin/cuda-checkpoint" {
		t.Errorf("popTestCudaPath() after checkpoint-free Pause/Resume = %v, want %q", got, "/usr/bin/cuda-checkpoint")
	}
}

func TestSaveGatesOnPriorPostResume(t *testing.T) {
	t.Run("rejects_while_deferred_and_succeeds_after_resume", func(t *testing.T) {
		k, w, l := bootSaveTestKernel(t)
		mustPause(t, l)
		if err := saveKernelForTest(t, k, w, "/usr/bin/cuda-checkpoint-1", false); err != nil {
			t.Fatalf("first Save() failed: %v", err)
		}
		if err := PostResume(k, nil /* timeline */); err != nil {
			t.Fatalf("first PostResume() failed: %v", err)
		}
		if err := saveKernelForTest(t, k, w, "/usr/bin/cuda-checkpoint-2", false); err == nil {
			t.Fatalf("second Save() succeeded while deferred PostResume was pending, want error")
		}
		if !k.HasCheckpointState(cudaCheckpointPathKey) {
			t.Fatalf("first checkpoint CUDA key lost after rejected Save()")
		}

		mustResume(t, l)
		if k.HasCheckpointState(cudaCheckpointPathKey) {
			t.Fatalf("first checkpoint CUDA key still present after Resume()")
		}
		if err := saveKernelForTest(t, k, w, "/usr/bin/cuda-checkpoint-3", false); err != nil {
			t.Fatalf("third Save() failed: %v", err)
		}
		if !k.HasCheckpointState(cudaCheckpointPathKey) {
			t.Fatalf("third checkpoint CUDA key missing before PostResume()")
		}
		if err := PostResume(k, nil /* timeline */); err != nil {
			t.Fatalf("third PostResume() failed: %v", err)
		}
		if k.HasCheckpointState(cudaCheckpointPathKey) {
			t.Errorf("third checkpoint CUDA key still present after PostResume()")
		}
	})

	t.Run("hookless_and_prior_exec_config_not_armed", func(t *testing.T) {
		k, w, l := bootSaveTestKernel(t)
		// Saved exec config from an earlier checkpoint must be preserved for
		// restore without arming or running SaveRestoreExecResume on saves with
		// empty execOpts.Argv (which also exercises hookless paused double-saves).
		k.SaveRestoreExecConfig = &kernel.SaveRestoreExecConfig{
			Argv: []string{"/nonexistent/save-restore-hook"},
		}
		mustPause(t, l)
		for i := range 2 {
			if err := saveKernelForTest(t, k, w, "" /* cudaCheckpointPath */, false); err != nil {
				t.Fatalf("Save() #%d failed: %v", i+1, err)
			}
			if err := PostResume(k, nil /* timeline */); err != nil {
				t.Fatalf("PostResume() #%d failed: %v", i+1, err)
			}
		}
		// A CUDA-only save must run postResumeCuda without invoking the saved exec hook.
		if err := saveKernelForTest(t, k, w, "/usr/bin/cuda-checkpoint", false); err != nil {
			t.Fatalf("CUDA Save() failed: %v", err)
		}
		if err := PostResume(k, nil /* timeline */); err != nil {
			t.Fatalf("CUDA PostResume() failed: %v", err)
		}
		mustResume(t, l)
		if k.HasCheckpointState(cudaCheckpointPathKey) {
			t.Errorf("CUDA key still present after Resume()")
		}
		if k.SaveRestoreExecConfig == nil || len(k.SaveRestoreExecConfig.Argv) != 1 || k.SaveRestoreExecConfig.Argv[0] != "/nonexistent/save-restore-hook" {
			t.Errorf("SaveRestoreExecConfig = %+v, want preserved config", k.SaveRestoreExecConfig)
		}
	})

	t.Run("waits_for_in_flight_resume_and_aborts_on_pause", func(t *testing.T) {
		for _, pauseMidWait := range []bool{false, true} {
			name := "completes_after_resume"
			if pauseMidWait {
				name = "fails_fast_when_paused"
			}
			t.Run(name, func(t *testing.T) {
				k, _, l := bootSaveTestKernel(t)
				mustPause(t, l)
				started := make(chan struct{})
				release := make(chan struct{})
				var finished atomic.Bool
				if err := k.RunSave(func() (kernel.PostResumeFunc, error) {
					return func(*timing.Timeline) error {
						close(started)
						<-release
						finished.Store(true)
						return nil
					}, nil
				}); err != nil {
					t.Fatalf("first RunSave() failed: %v", err)
				}
				resumeDone := make(chan error, 1)
				go func() { resumeDone <- l.Resume(&ContainerArgs{}, &struct{}{}) }()
				<-started

				var ranAfterFinish atomic.Bool
				secondDone := make(chan error, 1)
				go func() {
					secondDone <- k.RunSave(func() (kernel.PostResumeFunc, error) {
						ranAfterFinish.Store(finished.Load())
						return nil, nil
					})
				}()
				select {
				case err := <-secondDone:
					t.Fatalf("second RunSave() returned %v while hook was running", err)
				case <-time.After(50 * time.Millisecond):
				}

				if pauseMidWait {
					// Pausing after second RunSave has already started waiting must
					// wake it with an error rather than deadlocking on the paused hook;
					// a third RunSave started while already paused must also fail fast.
					mustPause(t, l)
					if err := <-secondDone; err == nil {
						t.Fatalf("waiting RunSave() succeeded after Pause(), want error")
					}
					if err := k.RunSave(func() (kernel.PostResumeFunc, error) { return nil, nil }); err == nil {
						t.Fatalf("third RunSave() succeeded while hook paused, want error")
					}
					mustResume(t, l)
					close(release)
				} else {
					close(release)
					if err := <-secondDone; err != nil {
						t.Fatalf("second RunSave() failed: %v", err)
					}
					if !ranAfterFinish.Load() {
						t.Errorf("second RunSave() ran before first PostResume finished")
					}
				}
				if err := <-resumeDone; err != nil {
					t.Fatalf("Lifecycle.Resume() failed: %v", err)
				}
			})
		}
	})

	t.Run("failed_deferred_resume_fails_next_save", func(t *testing.T) {
		k, _, l := bootSaveTestKernel(t)
		mustPause(t, l)
		wantErr := errors.New("resume hook failed")
		if err := k.RunSave(func() (kernel.PostResumeFunc, error) {
			return func(*timing.Timeline) error { return wantErr }, nil
		}); err != nil {
			t.Fatalf("first RunSave() failed: %v", err)
		}
		if err := l.Resume(&ContainerArgs{}, &struct{}{}); !errors.Is(err, wantErr) {
			t.Fatalf("Lifecycle.Resume() = %v, want %v", err, wantErr)
		}
		called := false
		if err := k.RunSave(func() (kernel.PostResumeFunc, error) {
			called = true
			return nil, nil
		}); !errors.Is(err, wantErr) || called {
			t.Fatalf("second RunSave() err=%v called=%v, want wrapping %v and called=false", err, called, wantErr)
		}
	})

	t.Run("failed_save_undoes_presave", func(t *testing.T) {
		for _, paused := range []bool{false, true} {
			name := "unpaused"
			if paused {
				name = "paused"
			}
			t.Run(name, func(t *testing.T) {
				k, w, l := bootSaveTestKernel(t)
				if paused {
					mustPause(t, l)
				}
				if err := saveKernelForTest(t, k, w, "/usr/bin/cuda-checkpoint", true /* readOnly */); err == nil {
					t.Fatalf("Save() to read-only file succeeded, want error")
				}
				if got := k.HasCheckpointState(cudaCheckpointPathKey); got != paused {
					t.Fatalf("HasCheckpointState(%q) right after failed Save() = %v, want %v", cudaCheckpointPathKey, got, paused)
				}
				if paused {
					mustResume(t, l)
					if k.HasCheckpointState(cudaCheckpointPathKey) {
						t.Errorf("CUDA key still present after Resume()")
					}
				}
			})
		}
	})

	t.Run("pause_before_post_resume_and_kill_while_deferred", func(t *testing.T) {
		k, w, l := bootSaveTestKernel(t)
		// Unpaused Save followed by Pause before PostResume must defer to Resume.
		if err := saveKernelForTest(t, k, w, "/usr/bin/cuda-checkpoint", false); err != nil {
			t.Fatalf("Save() failed: %v", err)
		}
		mustPause(t, l)
		if err := PostResume(k, nil /* timeline */); err != nil {
			t.Fatalf("PostResume() failed: %v", err)
		}
		if !k.HasCheckpointState(cudaCheckpointPathKey) {
			t.Fatalf("CUDA key missing while paused")
		}
		mustResume(t, l)
		if k.HasCheckpointState(cudaCheckpointPathKey) {
			t.Fatalf("CUDA key still present after Resume()")
		}

		// Kill while a save's PostResume is deferred discards it silently.
		mustPause(t, l)
		ran := false
		if err := k.RunSave(func() (kernel.PostResumeFunc, error) {
			return func(*timing.Timeline) error { ran = true; return nil }, nil
		}); err != nil {
			t.Fatalf("RunSave() failed: %v", err)
		}
		k.Kill(linux.WaitStatusExit(0))
		mustResume(t, l)
		if ran {
			t.Errorf("deferred save PostResume ran after Kernel.Kill()")
		}
	})
}

func TestFinalNonLifecycleUnpauseRunsDeferredPostResume(t *testing.T) {
	k, w, l := bootSaveTestKernel(t)
	mustPause(t, l)
	if err := saveKernelForTest(t, k, w, "/usr/bin/cuda-checkpoint", false); err != nil {
		t.Fatalf("Save() failed: %v", err)
	}
	if err := PostResume(k, nil /* timeline */); err != nil {
		t.Fatalf("PostResume() failed: %v", err)
	}

	// Temporary stop while paused leaves deferred work pending.
	k.RebuildTraceContexts()
	if !k.IsPaused() || !k.HasCheckpointState(cudaCheckpointPathKey) {
		t.Fatalf("after RebuildTraceContexts: IsPaused=%v HasKey=%v, want true/true", k.IsPaused(), k.HasCheckpointState(cudaCheckpointPathKey))
	}

	// Temporary stop outlasting Lifecycle.Resume runs deferred work on final Unpause.
	k.Pause()
	mustResume(t, l)
	if !k.IsPaused() || !k.HasCheckpointState(cudaCheckpointPathKey) {
		t.Fatalf("while temp stop held: IsPaused=%v HasKey=%v, want true/true", k.IsPaused(), k.HasCheckpointState(cudaCheckpointPathKey))
	}
	k.Unpause()
	if k.IsPaused() || k.HasCheckpointState(cudaCheckpointPathKey) {
		t.Errorf("after final Unpause: IsPaused=%v HasKey=%v, want false/false", k.IsPaused(), k.HasCheckpointState(cudaCheckpointPathKey))
	}
}

func TestPausedPostRestore(t *testing.T) {
	t.Run("waits_for_unpause_and_consumes_hooks", func(t *testing.T) {
		k, w, _ := bootSaveTestKernel(t)
		stashTestCudaKeys(k, "/usr/bin/cuda-checkpoint")
		k.Pause()
		done := make(chan error, 1)
		go func() { done <- PostRestore(k, nil /* timeline */) }()
		waitForPausedPostResume(k)

		select {
		case err := <-done:
			t.Fatalf("PostRestore() returned %v before final unpause", err)
		case <-time.After(50 * time.Millisecond):
		}
		if !k.HasCheckpointState(cudaCheckpointPathKey) {
			t.Fatalf("CUDA key missing while paused")
		}
		if err := saveKernelForTest(t, k, w, "/usr/bin/cuda-checkpoint-2", false); err == nil {
			t.Fatalf("Save() succeeded while deferred PostRestore was pending, want error")
		}
		if err := k.UnpauseWithPostResume(); err != nil {
			t.Fatalf("UnpauseWithPostResume() failed: %v", err)
		}
		if err := <-done; err != nil {
			t.Fatalf("PostRestore() failed: %v", err)
		}
		if k.HasCheckpointState(cudaCheckpointPathKey) {
			t.Errorf("CUDA key still present after unpause")
		}
	})

	t.Run("propagates_deferred_error_from_plain_unpause", func(t *testing.T) {
		k, _, _ := bootSaveTestKernel(t)
		wantErr := errors.New("restore hook failed")
		k.Pause()
		done := make(chan error, 1)
		go func() {
			done <- k.RunOrDeferPostRestore(nil /* timeline */, func(*timing.Timeline) error { return wantErr })
		}()
		waitForPausedPostResume(k)
		k.Unpause()
		if err := <-done; !errors.Is(err, wantErr) {
			t.Fatalf("RunOrDeferPostRestore() = %v, want %v", err, wantErr)
		}
	})

	t.Run("fails_on_signal_all_or_kill", func(t *testing.T) {
		for _, viaKill := range []bool{false, true} {
			name := "signal_all"
			if viaKill {
				name = "kill"
			}
			t.Run(name, func(t *testing.T) {
				k, _, _ := bootSaveTestKernel(t)
				stashTestCudaKeys(k, "/usr/bin/cuda-checkpoint")
				k.Pause()
				done := make(chan error, 1)
				go func() { done <- PostRestore(k, nil /* timeline */) }()
				waitForPausedPostResume(k)

				wantErr := errors.New("loader destroyed")
				if viaKill {
					k.Kill(linux.WaitStatusTerminationSignal(linux.SIGKILL))
				} else {
					k.SignalAllCheckpointWaiters(wantErr)
				}
				err := <-done
				if err == nil || (!viaKill && !errors.Is(err, wantErr)) {
					t.Fatalf("PostRestore() = %v, want cancellation error", err)
				}
				if !k.HasCheckpointState(cudaCheckpointPathKey) {
					t.Errorf("cancelled PostRestore() unexpectedly consumed CUDA key")
				}
				if err := k.UnpauseWithPostResume(); err != nil {
					t.Errorf("UnpauseWithPostResume() after cancellation = %v, want nil", err)
				}
			})
		}
	})
}

func TestLifecycleResumeConcurrentWithPostResume(t *testing.T) {
	k, _, l := bootSaveTestKernel(t)
	for i := range 64 {
		mustPause(t, l)
		var runs atomic.Int32
		if err := k.RunSave(func() (kernel.PostResumeFunc, error) {
			return func(*timing.Timeline) error { runs.Add(1); return nil }, nil
		}); err != nil {
			t.Fatalf("iter %d: RunSave() failed: %v", i, err)
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		errs := make(chan error, 2)
		wg.Add(2)
		go func() { defer wg.Done(); <-start; errs <- PostResume(k, nil) }()
		go func() { defer wg.Done(); <-start; errs <- l.Resume(&ContainerArgs{}, &struct{}{}) }()
		if i%2 == 1 {
			wg.Add(1)
			go func() { defer wg.Done(); <-start; k.Pause(); k.Unpause() }()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("iter %d: unexpected error: %v", i, err)
			}
		}
		if k.IsPaused() || runs.Load() != 1 {
			t.Fatalf("iter %d: IsPaused=%v runs=%d, want false/1", i, k.IsPaused(), runs.Load())
		}
	}

	// If Resume wins the race and fails, PostResume must also observe the error.
	mustPause(t, l)
	wantErr := errors.New("resume hook failed")
	var runs atomic.Int32
	if err := k.RunSave(func() (kernel.PostResumeFunc, error) {
		return func(*timing.Timeline) error { runs.Add(1); return wantErr }, nil
	}); err != nil {
		t.Fatalf("RunSave() failed: %v", err)
	}
	if err := l.Resume(&ContainerArgs{}, &struct{}{}); !errors.Is(err, wantErr) {
		t.Fatalf("Lifecycle.Resume() = %v, want %v", err, wantErr)
	}
	if err := PostResume(k, nil /* timeline */); !errors.Is(err, wantErr) {
		t.Fatalf("PostResume() = %v, want %v", err, wantErr)
	}
	if got := runs.Load(); got != 1 {
		t.Errorf("postResume ran %d times, want 1", got)
	}
}
