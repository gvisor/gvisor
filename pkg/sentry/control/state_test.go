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
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/sentry/control/controlapi"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/host"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/state"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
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

type errWriter struct {
	err error
}

func (w errWriter) Write([]byte) (int, error) {
	return 0, w.err
}

func bootSaveTestKernel(t *testing.T) (*kernel.Kernel, *watchdog.Watchdog) {
	t.Helper()
	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("testutil.Boot() failed: %v", err)
	}
	ctx := k.SupervisorContext()
	hostFS, err := host.NewFilesystem(k.VFS())
	if err != nil {
		t.Fatalf("host.NewFilesystem() failed: %v", err)
	}
	k.SetHostMount(k.VFS().NewDisconnectedMount(hostFS, nil, &vfs.MountOptions{}))
	hostFS.DecRef(ctx)
	t.Cleanup(k.Release)
	k.GlobalInit().Release(ctx)
	k.TestOnlySetGlobalInit(nil)
	w := watchdog.New(k, watchdog.Opts{TaskTimeout: time.Minute})
	t.Cleanup(w.Stop)
	return k, w
}

func TestSaveResumeFailureDoesNotSetSaveStatus(t *testing.T) {
	k, w := bootSaveTestKernel(t)

	resumeOpts := &state.SaveOpts{
		Destination: errWriter{err: io.ErrClosedPipe},
		Resume:      true,
	}
	if err := Save(k, w, resumeOpts, &controlapi.SaveRestoreExecOpts{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Save(Resume=true) = %v, want %v", err, io.ErrClosedPipe)
	}
	if k.TaskSet().IsExiting() {
		t.Error("TaskSet().IsExiting() = true after failed resuming save, want false")
	}
	if saved, autosaved, saveErr := k.SaveStatus(); saved || autosaved || saveErr != nil {
		t.Fatalf("SaveStatus() after failed resuming save = (%v, %v, %v), want (false, false, nil)", saved, autosaved, saveErr)
	}

	exitOpts := &state.SaveOpts{
		Destination: io.Discard,
		Resume:      false,
	}
	if err := Save(k, w, exitOpts, &controlapi.SaveRestoreExecOpts{}); err != nil {
		t.Fatalf("Save(Resume=false) = %v, want nil", err)
	}
	if !k.TaskSet().IsExiting() {
		t.Error("TaskSet().IsExiting() = false after non-resuming save, want true")
	}
	if saved, autosaved, saveErr := k.SaveStatus(); !saved || autosaved || saveErr != nil {
		t.Fatalf("SaveStatus() after non-resuming save = (%v, %v, %v), want (true, false, nil)", saved, autosaved, saveErr)
	}
}

func TestSaveResumeSuccessDoesNotMaskExitSaveError(t *testing.T) {
	k, w := bootSaveTestKernel(t)

	resumeOpts := &state.SaveOpts{
		Destination: io.Discard,
		Resume:      true,
	}
	if err := Save(k, w, resumeOpts, &controlapi.SaveRestoreExecOpts{}); err != nil {
		t.Fatalf("Save(Resume=true) = %v, want nil", err)
	}
	if k.TaskSet().IsExiting() {
		t.Error("TaskSet().IsExiting() = true after resuming save, want false")
	}
	if saved, autosaved, saveErr := k.SaveStatus(); saved || autosaved || saveErr != nil {
		t.Fatalf("SaveStatus() after resuming save = (%v, %v, %v), want (false, false, nil)", saved, autosaved, saveErr)
	}

	exitOpts := &state.SaveOpts{
		Destination: errWriter{err: io.ErrClosedPipe},
		Resume:      false,
	}
	if err := Save(k, w, exitOpts, &controlapi.SaveRestoreExecOpts{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Save(Resume=false) = %v, want %v", err, io.ErrClosedPipe)
	}
	if !k.TaskSet().IsExiting() {
		t.Error("TaskSet().IsExiting() = false after failed non-resuming save, want true")
	}
	if saved, autosaved, saveErr := k.SaveStatus(); saved || autosaved || !errors.Is(saveErr, io.ErrClosedPipe) {
		t.Fatalf("SaveStatus() after failed non-resuming save = (%v, %v, %v), want (false, false, %v)", saved, autosaved, saveErr, io.ErrClosedPipe)
	}
}

func TestSaveResumeAutosaveDoesNotSetSaveStatus(t *testing.T) {
	k, w := bootSaveTestKernel(t)

	resumeAutosaveOpts := &state.SaveOpts{
		Destination: io.Discard,
		Resume:      true,
		Autosave:    true,
	}
	if err := Save(k, w, resumeAutosaveOpts, &controlapi.SaveRestoreExecOpts{}); err != nil {
		t.Fatalf("Save(Resume=true, Autosave=true) = %v, want nil", err)
	}
	if k.TaskSet().IsExiting() {
		t.Error("TaskSet().IsExiting() = true after resuming autosave, want false")
	}
	if saved, autosaved, saveErr := k.SaveStatus(); saved || autosaved || saveErr != nil {
		t.Fatalf("SaveStatus() after resuming autosave = (%v, %v, %v), want (false, false, nil)", saved, autosaved, saveErr)
	}
}

func TestSaveNonResumeAutosaveSetsAutosaveStatus(t *testing.T) {
	k, w := bootSaveTestKernel(t)

	autosaveOpts := &state.SaveOpts{
		Destination: io.Discard,
		Resume:      false,
		Autosave:    true,
	}
	if err := Save(k, w, autosaveOpts, &controlapi.SaveRestoreExecOpts{}); err != nil {
		t.Fatalf("Save(Resume=false, Autosave=true) = %v, want nil", err)
	}
	if !k.TaskSet().IsExiting() {
		t.Error("TaskSet().IsExiting() = false after exiting autosave, want true")
	}
	if saved, autosaved, saveErr := k.SaveStatus(); !saved || !autosaved || saveErr != nil {
		t.Fatalf("SaveStatus() after exiting autosave = (%v, %v, %v), want (true, true, nil)", saved, autosaved, saveErr)
	}
}
