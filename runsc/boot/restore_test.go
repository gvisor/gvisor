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

package boot

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/state/statefile"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/timing"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/specutils"
	"gvisor.dev/gvisor/runsc/version"
)

func TestTSCOffsetFromSnapshot(t *testing.T) {
	const (
		ghz3     = uint64(3_000_000_000)
		nsPerDay = uint64(86_400_000_000_000)
	)
	for _, tc := range []struct {
		name         string
		baseCycle    uint64
		baseFreq     uint64
		baseRealtime uint64
		curCycle     uint64
		curRealtime  uint64
		want         uint64
		wantOK       bool
	}{
		{
			name:         "NoTimeElapsed",
			baseCycle:    1000,
			baseFreq:     ghz3,
			baseRealtime: 5_000,
			curCycle:     400,
			curRealtime:  5_000,
			want:         600,
			wantOK:       true,
		},
		{
			name:         "RealtimeBehindSnapshot",
			baseCycle:    1000,
			baseFreq:     ghz3,
			baseRealtime: 10_000,
			curCycle:     400,
			curRealtime:  5_000,
			want:         600,
			wantOK:       true,
		},
		{
			name:         "OneSecond",
			baseCycle:    1000,
			baseFreq:     ghz3,
			baseRealtime: 0,
			curCycle:     1000,
			curRealtime:  1_000_000_000,
			want:         ghz3,
			wantOK:       true,
		},
		{
			// deltaNs * baseFreq overflows 64 bits here.
			name:         "OneDay",
			baseCycle:    1_000_000,
			baseFreq:     ghz3,
			baseRealtime: 1_000,
			curCycle:     1_000_000,
			curRealtime:  1_000 + nsPerDay,
			want:         86_400 * ghz3,
			wantOK:       true,
		},
		{
			name:         "NegativeOffset",
			baseCycle:    1000,
			baseFreq:     ghz3,
			baseRealtime: 0,
			curCycle:     5000,
			curRealtime:  0,
			want:         ^uint64(4000) + 1,
			wantOK:       true,
		},
		{
			name:         "ElapsedCyclesOverflow",
			baseCycle:    0,
			baseFreq:     math.MaxUint64,
			baseRealtime: 0,
			curCycle:     0,
			curRealtime:  2_000_000_000,
			wantOK:       false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := tscOffsetFromSnapshot(tc.baseCycle, tc.baseFreq, tc.baseRealtime, tc.curCycle, tc.curRealtime)
			if ok != tc.wantOK {
				t.Fatalf("tscOffsetFromSnapshot() ok = %t, want %t", ok, tc.wantOK)
			}
			if ok && got != tc.want {
				t.Errorf("tscOffsetFromSnapshot() = %d, want %d", got, tc.want)
			}
		})
	}
}

func writeTestStatefile(t *testing.T, metadata map[string]string) *os.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "checkpoint.img")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("os.Create(%q): %v", path, err)
	}
	w, err := statefile.NewWriter(f, nil, metadata)
	if err != nil {
		_ = f.Close()
		t.Fatalf("statefile.NewWriter: %v", err)
	}
	if _, err := w.Write([]byte("dummy-state")); err != nil {
		_ = w.Close()
		t.Fatalf("statefile write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("statefile close: %v", err)
	}
	rf, err := os.Open(path)
	if err != nil {
		t.Fatalf("os.Open(%q): %v", path, err)
	}
	return rf
}

func validRestoreMetadata(t *testing.T, totalContainers string) map[string]string {
	t.Helper()
	specsStr, err := specutils.ConvertSpecsToString(map[string]*specs.Spec{
		"root": testSpec(),
		"sub1": testSpec(),
	})
	if err != nil {
		t.Fatalf("specutils.ConvertSpecsToString: %v", err)
	}
	return map[string]string{
		ContainerCountKey:  totalContainers,
		ContainerSpecsKey:  specsStr,
		VersionKey:         version.Version(),
		noRootContainerKey: "false",
	}
}

func newSubcontainerStartArgs(t *testing.T, cid string) (*sentryapi.StartArgs, func()) {
	t.Helper()
	spec := testSpec()
	spec.Process.Terminal = true
	spec.Annotations = map[string]string{
		"io.kubernetes.cri.container-name": cid,
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	cleanup := func() {
		_ = r.Close()
		_ = w.Close()
	}
	return &sentryapi.StartArgs{
		CID:  cid,
		Spec: spec,
		Conf: testConfig(),
		FilePayload: urpc.FilePayload{
			Files: []*os.File{r},
		},
	}, cleanup
}

func cleanupRestorer(r *restorer) {
	if r == nil {
		return
	}
	r.mu.Lock()
	for _, info := range r.containers {
		for _, f := range info.stdioFDs {
			_ = f.Close()
		}
		info.stdioFDs = nil
		for _, f := range info.goferFDs {
			_ = f.Close()
		}
		info.goferFDs = nil
		for _, f := range info.goferFilestoreFDs {
			_ = f.Close()
		}
		info.goferFilestoreFDs = nil
		if info.devGoferFD != nil {
			_ = info.devGoferFD.Close()
			info.devGoferFD = nil
		}
	}
	sf := r.stateFile
	r.stateFile = nil
	df := r.deviceFile
	r.deviceFile = nil
	mf := r.mainMF
	r.mainMF = nil
	r.mu.Unlock()
	if sf != nil {
		_ = sf.Close()
	}
	if df != nil {
		_ = df.Close()
	}
	if mf != nil {
		mf.Destroy()
	}
}

func newSyntheticRestoringManager() (*Loader, *containerManager, *restorer) {
	l := &Loader{
		state:          restoringUnstarted,
		containerIDs:   make(map[string]string),
		containerSpecs: make(map[string]*specs.Spec),
	}
	l.restoreDone = sync.NewCond(&l.mu)
	// Skip background heap release goroutine since l.k is nil in this unit test.
	l.startupHeapReleasePending.Store(true)
	cm := &containerManager{l: l}
	r := &restorer{
		cm:                cm,
		totalContainers:   3,
		timer:             timing.New("test", time.Now()),
		checkpointedSpecs: map[string]*specs.Spec{"sub1": testSpec()},
	}
	cm.restorer = r
	return l, cm, r
}

func TestRestorePublishesRestorerAfterInit(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("createLoader: %v", err)
	}
	defer l.Destroy()
	defer cleanup()

	sf := writeTestStatefile(t, validRestoreMetadata(t, "3"))
	defer func() { _ = sf.Close() }()
	opts := &sentryapi.RestoreOpts{
		FilePayload: urpc.FilePayload{Files: []*os.File{sf}},
	}
	subArgs, closeSub := newSubcontainerStartArgs(t, "sub1")
	defer closeSub()

	var (
		wg          sync.WaitGroup
		restoreErr  error
		restoreRep  sentryapi.RestoreReply
		subErr      error
		subRep      sentryapi.RestoreReply
		subAttempts int
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		restoreErr = l.ctrl.manager.Restore(opts, &restoreRep)
	}()
	go func() {
		defer wg.Done()
		deadline := time.Now().Add(5 * time.Second)
		for {
			subAttempts++
			subErr = l.ctrl.manager.RestoreSubcontainer(subArgs, &subRep)
			if subErr == nil || !strings.Contains(subErr.Error(), "state=created") || !time.Now().Before(deadline) {
				return
			}
			runtime.Gosched()
		}
	}()
	wg.Wait()

	cm := l.ctrl.manager
	cm.l.mu.Lock()
	r := cm.restorer
	state := cm.l.state
	cm.l.mu.Unlock()
	defer cleanupRestorer(r)

	if restoreErr != nil {
		t.Fatalf("Restore() = %v, want nil", restoreErr)
	}
	if restoreRep.KernelStarted {
		t.Errorf("Restore() KernelStarted = true, want false")
	}
	if subErr != nil {
		t.Fatalf("RestoreSubcontainer() after %d attempts = %v, want nil", subAttempts, subErr)
	}
	if subRep.KernelStarted {
		t.Errorf("RestoreSubcontainer() KernelStarted = true, want false")
	}
	if state != restoringUnstarted {
		t.Fatalf("loader state = %v, want %v", state, restoringUnstarted)
	}
	if r == nil {
		t.Fatalf("cm.restorer = nil, want non-nil")
	}
	r.mu.Lock()
	gotContainers := len(r.containers)
	r.mu.Unlock()
	if gotContainers != 2 {
		t.Errorf("len(r.containers) = %d, want 2", gotContainers)
	}
}

func TestRestoreInvalidMetadataNeverPublishesRestoringUnstarted(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(map[string]string)
	}{
		{
			name: "MismatchedVersion",
			mutate: func(m map[string]string) {
				m[VersionKey] = "wrong-version"
			},
		},
		{
			name: "InvalidContainerCount",
			mutate: func(m map[string]string) {
				m[ContainerCountKey] = "0"
			},
		},
		{
			name: "NoRootContainerMismatch",
			mutate: func(m map[string]string) {
				m[noRootContainerKey] = "true"
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, cleanup, err := createLoader(testConfig(), testSpec())
			if err != nil {
				t.Fatalf("createLoader: %v", err)
			}
			defer l.Destroy()
			defer cleanup()

			md := validRestoreMetadata(t, "3")
			tc.mutate(md)
			sf := writeTestStatefile(t, md)
			defer func() { _ = sf.Close() }()
			opts := &sentryapi.RestoreOpts{
				FilePayload: urpc.FilePayload{Files: []*os.File{sf}},
			}
			subArgs, closeSub := newSubcontainerStartArgs(t, "sub1")
			defer closeSub()

			done := make(chan struct{})
			var (
				wg         sync.WaitGroup
				sawBadSub  bool
				sawUnstart bool
			)
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-done:
						return
					default:
					}
					l.mu.Lock()
					if l.state == restoringUnstarted {
						sawUnstart = true
					}
					l.mu.Unlock()
					var rep sentryapi.RestoreReply
					if err := l.ctrl.manager.RestoreSubcontainer(subArgs, &rep); err == nil {
						sawBadSub = true
						return
					}
					runtime.Gosched()
				}
			}()

			var rep sentryapi.RestoreReply
			restoreErr := l.ctrl.manager.Restore(opts, &rep)
			close(done)
			wg.Wait()

			if restoreErr == nil {
				t.Fatalf("Restore() = nil, want error")
			}
			if sawUnstart {
				t.Errorf("observed l.state == restoringUnstarted for invalid metadata")
			}
			if sawBadSub {
				t.Errorf("RestoreSubcontainer() unexpectedly succeeded for invalid metadata")
			}
			cm := l.ctrl.manager
			cm.l.mu.Lock()
			gotState := cm.l.state
			gotRestorer := cm.restorer
			gotRestoreErr := cm.l.restoreErr
			cm.l.mu.Unlock()
			l.lifecycleCPUs.mu.Lock()
			gotRestoring := l.lifecycleCPUs.restoring
			l.lifecycleCPUs.mu.Unlock()
			if gotState != restoreFailed {
				t.Errorf("loader state = %v, want %v", gotState, restoreFailed)
			}
			if gotRestoreErr == nil {
				t.Errorf("loader restoreErr = nil, want non-nil")
			}
			if gotRestoring {
				t.Errorf("lifecycleCPUs.restoring = true, want false")
			}
			if gotRestorer != nil {
				cleanupRestorer(gotRestorer)
				t.Errorf("cm.restorer = %v, want nil", gotRestorer)
			}
		})
	}
}

func TestRestoreConcurrentRestoreCallsSerializeCleanly(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("createLoader: %v", err)
	}
	defer l.Destroy()
	defer cleanup()

	badMD1 := validRestoreMetadata(t, "3")
	badMD1[VersionKey] = "wrong-1"
	badMD2 := validRestoreMetadata(t, "3")
	badMD2[VersionKey] = "wrong-2"
	sf1 := writeTestStatefile(t, badMD1)
	defer func() { _ = sf1.Close() }()
	sf2 := writeTestStatefile(t, badMD2)
	defer func() { _ = sf2.Close() }()

	start := make(chan struct{})
	var (
		wg   sync.WaitGroup
		err1 error
		err2 error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		var rep sentryapi.RestoreReply
		err1 = l.ctrl.manager.Restore(&sentryapi.RestoreOpts{
			FilePayload: urpc.FilePayload{Files: []*os.File{sf1}},
		}, &rep)
	}()
	go func() {
		defer wg.Done()
		<-start
		var rep sentryapi.RestoreReply
		err2 = l.ctrl.manager.Restore(&sentryapi.RestoreOpts{
			FilePayload: urpc.FilePayload{Files: []*os.File{sf2}},
		}, &rep)
	}()
	close(start)
	wg.Wait()

	if err1 == nil || err2 == nil {
		t.Fatalf("Restore() errs = (%v, %v), want both non-nil", err1, err2)
	}
	secondSawFailed := strings.Contains(err1.Error(), "state=restoreFailed") || strings.Contains(err2.Error(), "state=restoreFailed")
	if !secondSawFailed {
		t.Errorf("expected one Restore() to observe state=restoreFailed, got (%v, %v)", err1, err2)
	}
	cm := l.ctrl.manager
	cm.l.mu.Lock()
	gotState := cm.l.state
	gotRestorer := cm.restorer
	cm.l.mu.Unlock()
	if gotState != restoreFailed {
		t.Errorf("loader state = %v, want %v", gotState, restoreFailed)
	}
	if gotRestorer != nil {
		cleanupRestorer(gotRestorer)
		t.Errorf("cm.restorer = %v, want nil", gotRestorer)
	}
}

func TestRestoreSubcontainerConcurrentStateTransition(t *testing.T) {
	firstErr := errors.New("restore failed")
	for _, tc := range []struct {
		name        string
		trigger     func(*Loader, *containerManager)
		wantState   loaderState
		wantErr     error
		wantSubErrs []string
	}{
		{
			name: "OnRestoreUnstartedFailed",
			trigger: func(_ *Loader, cm *containerManager) {
				cm.onRestoreUnstartedFailed(firstErr)
			},
			wantState:   restoreFailed,
			wantErr:     firstErr,
			wantSubErrs: []string{"state=restoreFailed"},
		},
		{
			name: "OnRestoreDoneFromRestoringStarted",
			trigger: func(l *Loader, cm *containerManager) {
				l.mu.Lock()
				l.state = restoringStarted
				l.mu.Unlock()
				cm.onRestoreDone(sentryapi.Savings{})
			},
			wantState:   restored,
			wantErr:     nil,
			wantSubErrs: []string{"state=restoringStarted", "state=restored"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i < 50; i++ {
				l, cm, r := newSyntheticRestoringManager()
				subArgs, closeSub := newSubcontainerStartArgs(t, "sub1")
				start := make(chan struct{})
				var (
					wg     sync.WaitGroup
					subErr error
				)
				wg.Add(2)
				go func() {
					defer wg.Done()
					<-start
					var rep sentryapi.RestoreReply
					subErr = cm.RestoreSubcontainer(subArgs, &rep)
				}()
				go func() {
					defer wg.Done()
					<-start
					tc.trigger(l, cm)
				}()
				close(start)
				wg.Wait()

				cm.l.mu.Lock()
				gotState := cm.l.state
				gotRestorer := cm.restorer
				gotErr := cm.l.restoreErr
				_, registeredID := cm.l.containerIDs["sub1"]
				_, registeredSpec := cm.l.containerSpecs["sub1"]
				cm.l.mu.Unlock()
				r.mu.Lock()
				gotContainers := len(r.containers)
				r.mu.Unlock()

				cleanupRestorer(r)
				closeSub()

				if gotState != tc.wantState {
					t.Errorf("iter %d: state = %v, want %v", i, gotState, tc.wantState)
				}
				if gotRestorer != nil {
					t.Errorf("iter %d: cm.restorer = %v, want nil", i, gotRestorer)
				}
				if gotErr != tc.wantErr {
					t.Errorf("iter %d: restoreErr = %v, want %v", i, gotErr, tc.wantErr)
				}
				if subErr == nil {
					if !registeredID || !registeredSpec || gotContainers != 1 {
						t.Errorf("iter %d: subcontainer succeeded but registered=(id:%t, spec:%t, containers:%d)", i, registeredID, registeredSpec, gotContainers)
					}
				} else {
					matched := false
					for _, want := range tc.wantSubErrs {
						if strings.Contains(subErr.Error(), want) {
							matched = true
							break
						}
					}
					if !matched {
						t.Errorf("iter %d: RestoreSubcontainer() = %v, want one of %q", i, subErr, tc.wantSubErrs)
					}
					if registeredID || registeredSpec || gotContainers != 0 {
						t.Errorf("iter %d: subcontainer failed (%v) but registered=(id:%t, spec:%t, containers:%d)", i, subErr, registeredID, registeredSpec, gotContainers)
					}
				}
			}
		})
	}
}

func TestRestoreSubcontainerWithNilRestorer(t *testing.T) {
	l, cm, _ := newSyntheticRestoringManager()
	cm.l.mu.Lock()
	cm.restorer = nil
	cm.l.mu.Unlock()
	subArgs, closeSub := newSubcontainerStartArgs(t, "sub1")
	defer closeSub()

	var rep sentryapi.RestoreReply
	err := cm.RestoreSubcontainer(subArgs, &rep)
	if err == nil || !strings.Contains(err.Error(), "state=restoringUnstarted") {
		t.Fatalf("RestoreSubcontainer() = %v, want state=restoringUnstarted error", err)
	}
	l.mu.Lock()
	gotState := l.state
	gotErr := l.restoreErr
	l.mu.Unlock()
	if gotState != restoringUnstarted {
		t.Errorf("state = %v, want %v", gotState, restoringUnstarted)
	}
	if gotErr != nil {
		t.Errorf("restoreErr = %v, want nil", gotErr)
	}
}

func TestRestoreSubcontainerInvalidArgsDoNotAffectRestore(t *testing.T) {
	validArgs, closeValid := newSubcontainerStartArgs(t, "sub1")
	defer closeValid()
	for _, state := range []loaderState{restoringUnstarted, restoringStarted} {
		for _, tc := range []struct {
			name string
			args *sentryapi.StartArgs
		}{
			{name: "NilArgs", args: nil},
			{name: "NilSpec", args: &sentryapi.StartArgs{CID: "sub1", Conf: testConfig()}},
			{name: "MissingCID", args: &sentryapi.StartArgs{Spec: validArgs.Spec, Conf: testConfig()}},
			{name: "MissingFDs", args: &sentryapi.StartArgs{CID: "sub1", Spec: validArgs.Spec, Conf: testConfig()}},
		} {
			t.Run(state.String()+"/"+tc.name, func(t *testing.T) {
				l, cm, r := newSyntheticRestoringManager()
				l.mu.Lock()
				l.state = state
				l.mu.Unlock()

				var rep sentryapi.RestoreReply
				if err := cm.RestoreSubcontainer(tc.args, &rep); err == nil {
					t.Fatalf("RestoreSubcontainer() = nil, want error")
				}
				cm.l.mu.Lock()
				gotState := cm.l.state
				gotRestorer := cm.restorer
				gotErr := cm.l.restoreErr
				cm.l.mu.Unlock()
				if gotState != state {
					t.Errorf("state = %v, want %v", gotState, state)
				}
				if gotRestorer != r {
					t.Errorf("cm.restorer changed unexpectedly")
				}
				if gotErr != nil {
					t.Errorf("restoreErr = %v, want nil", gotErr)
				}
			})
		}
	}
}

func TestRestoreSubcontainerRejectsExcessDuplicateAndInvalidState(t *testing.T) {
	t.Run("ExcessContainers", func(t *testing.T) {
		l, cm, r := newSyntheticRestoringManager()
		r.totalContainers = 1
		r.mu.Lock()
		r.containers = []*containerInfo{{cid: "root", containerName: "root"}}
		r.mu.Unlock()
		subArgs, closeSub := newSubcontainerStartArgs(t, "sub1")
		defer closeSub()

		var rep sentryapi.RestoreReply
		err := cm.RestoreSubcontainer(subArgs, &rep)
		if err == nil || !strings.Contains(err.Error(), "all 1 containers already restored") {
			t.Fatalf("RestoreSubcontainer() = %v, want all 1 containers already restored", err)
		}
		l.mu.Lock()
		gotState := l.state
		_, hasID := l.containerIDs["sub1"]
		_, hasSpec := l.containerSpecs["sub1"]
		l.mu.Unlock()
		if gotState != restoringUnstarted {
			t.Errorf("state = %v, want %v", gotState, restoringUnstarted)
		}
		if hasID || hasSpec {
			t.Errorf("rejected subcontainer mutated loader maps: hasID=%t hasSpec=%t", hasID, hasSpec)
		}
	})

	for _, state := range []loaderState{restoringStarted, restoreFailed, restored} {
		t.Run("InvalidState/"+state.String(), func(t *testing.T) {
			l, cm, r := newSyntheticRestoringManager()
			r.totalContainers = 3
			r.mu.Lock()
			r.containers = []*containerInfo{{cid: "root", containerName: "root"}}
			r.mu.Unlock()
			l.mu.Lock()
			l.state = state
			l.mu.Unlock()

			subArgs, closeSub := newSubcontainerStartArgs(t, "sub1")
			defer closeSub()
			_, err := r.restoreSubcontainer(subArgs.Spec, subArgs.Conf, l, subArgs.CID, nil, nil, nil, nil, nil)
			want := "state=" + state.String()
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("restoreSubcontainer() = %v, want substring %q", err, want)
			}
			cm.l.mu.Lock()
			_, hasID := cm.l.containerIDs["sub1"]
			_, hasSpec := cm.l.containerSpecs["sub1"]
			gotRestorer := cm.restorer
			cm.l.mu.Unlock()
			r.mu.Lock()
			gotContainers := len(r.containers)
			r.mu.Unlock()
			if hasID || hasSpec || gotContainers != 1 || gotRestorer != r {
				t.Errorf("unexpected mutation: hasID=%t hasSpec=%t containers=%d restorerMatch=%t", hasID, hasSpec, gotContainers, gotRestorer == r)
			}
		})
	}

	t.Run("DuplicateNameAndCID", func(t *testing.T) {
		l, cm, r := newSyntheticRestoringManager()
		origSpec := testSpec()
		r.mu.Lock()
		r.containers = []*containerInfo{{cid: "root-cid", containerName: "sub1"}}
		r.mu.Unlock()
		l.mu.Lock()
		l.containerIDs["sub1"] = "root-cid"
		l.containerSpecs["sub1"] = origSpec
		l.mu.Unlock()

		dupNameArgs, closeDupName := newSubcontainerStartArgs(t, "other-cid")
		defer closeDupName()
		dupNameArgs.Spec.Annotations["io.kubernetes.cri.container-name"] = "sub1"
		var rep sentryapi.RestoreReply
		err := cm.RestoreSubcontainer(dupNameArgs, &rep)
		if err == nil || !strings.Contains(err.Error(), "already restored") {
			t.Fatalf("dup name RestoreSubcontainer() = %v, want already restored", err)
		}

		dupCIDArgs, closeDupCID := newSubcontainerStartArgs(t, "root-cid")
		defer closeDupCID()
		dupCIDArgs.Spec.Annotations["io.kubernetes.cri.container-name"] = "sub2"
		err = cm.RestoreSubcontainer(dupCIDArgs, &rep)
		if err == nil || !strings.Contains(err.Error(), "already belongs") {
			t.Fatalf("dup cid RestoreSubcontainer() = %v, want already belongs", err)
		}

		l.mu.Lock()
		gotState := l.state
		gotCID := l.containerIDs["sub1"]
		gotSpec := l.containerSpecs["sub1"]
		_, hasSub2 := l.containerIDs["sub2"]
		l.mu.Unlock()
		if gotState != restoringUnstarted {
			t.Errorf("state = %v, want %v", gotState, restoringUnstarted)
		}
		if gotCID != "root-cid" || gotSpec != origSpec || hasSub2 {
			t.Errorf("duplicate call mutated loader maps: cid=%q specMatch=%t hasSub2=%t", gotCID, gotSpec == origSpec, hasSub2)
		}
	})

	t.Run("UnnamedFallbackUsesNextUnnamed", func(t *testing.T) {
		l, _, r := newSyntheticRestoringManager()
		r.checkpointedSpecs = map[string]*specs.Spec{"root": testSpec()}
		l.mu.Lock()
		l.nextUnnamed = 2
		l.mu.Unlock()
		spec := testSpec()
		r.mu.Lock()
		name, err := r.registerContainerLocked(l, spec, "cid-fallback")
		r.mu.Unlock()
		if err != nil {
			t.Fatalf("registerContainerLocked: %v", err)
		}
		want := unnamedContainerPrefix + strconv.Itoa(2)
		if name != want {
			t.Errorf("name = %q, want %q", name, want)
		}
		l.mu.Lock()
		gotCID := l.containerIDs[want]
		gotNext := l.nextUnnamed
		l.mu.Unlock()
		if gotCID != "cid-fallback" || gotNext != 3 {
			t.Errorf("got cid=%q nextUnnamed=%d, want cid-fallback and 3", gotCID, gotNext)
		}
	})
}

func TestRestoreStateTransitions(t *testing.T) {
	firstErr := errors.New("first error")
	secondErr := errors.New("second error")

	t.Run("OnRestoreFailedRequiresRestoringStartedAndWakesWaiter", func(t *testing.T) {
		l, cm, _ := newSyntheticRestoringManager()
		l.lifecycleCPUs.holdForRestore()
		l.mu.Lock()
		l.state = restoringStarted
		l.mu.Unlock()

		waitErr := make(chan error, 1)
		go func() {
			waitErr <- l.waitRestore()
		}()
		cm.onRestoreFailed(firstErr)
		if got := <-waitErr; got != firstErr {
			t.Fatalf("waitRestore() = %v, want %v", got, firstErr)
		}
		cm.onRestoreFailed(secondErr)

		cm.l.mu.Lock()
		gotState := cm.l.state
		gotErr := cm.l.restoreErr
		gotRestorer := cm.restorer
		cm.l.mu.Unlock()
		l.lifecycleCPUs.mu.Lock()
		gotRestoring := l.lifecycleCPUs.restoring
		l.lifecycleCPUs.mu.Unlock()
		if gotState != restoreFailed || gotErr != firstErr || gotRestorer != nil || gotRestoring {
			t.Errorf("got state=%v err=%v restorer=%v restoring=%t", gotState, gotErr, gotRestorer, gotRestoring)
		}
	})

	t.Run("OnRestoreFailedNoOpOutsideRestoringStarted", func(t *testing.T) {
		for _, state := range []loaderState{created, restoringUnstarted, restored} {
			l, cm, r := newSyntheticRestoringManager()
			l.mu.Lock()
			l.state = state
			l.mu.Unlock()

			cm.onRestoreFailed(firstErr)

			cm.l.mu.Lock()
			gotState := cm.l.state
			gotErr := cm.l.restoreErr
			gotRestorer := cm.restorer
			cm.l.mu.Unlock()
			if gotState != state || gotErr != nil || gotRestorer != r {
				t.Errorf("state=%v: got state=%v err=%v restorerMatch=%t", state, gotState, gotErr, gotRestorer == r)
			}
		}
	})

	t.Run("OnRestoreUnstartedFailedTransitionsAndPreservesStarted", func(t *testing.T) {
		for _, state := range []loaderState{created, restoringUnstarted} {
			l, cm, _ := newSyntheticRestoringManager()
			l.lifecycleCPUs.holdForRestore()
			l.mu.Lock()
			l.state = state
			l.mu.Unlock()

			cm.onRestoreUnstartedFailed(firstErr)
			cm.onRestoreUnstartedFailed(secondErr)

			cm.l.mu.Lock()
			gotState := cm.l.state
			gotErr := cm.l.restoreErr
			gotRestorer := cm.restorer
			cm.l.mu.Unlock()
			l.lifecycleCPUs.mu.Lock()
			gotRestoring := l.lifecycleCPUs.restoring
			l.lifecycleCPUs.mu.Unlock()
			if gotState != restoreFailed || gotErr != firstErr || gotRestorer != nil || gotRestoring {
				t.Errorf("state=%v: got state=%v err=%v restorer=%v restoring=%t", state, gotState, gotErr, gotRestorer, gotRestoring)
			}
		}

		for _, state := range []loaderState{restoringStarted, restored} {
			l, cm, r := newSyntheticRestoringManager()
			l.mu.Lock()
			l.state = state
			l.mu.Unlock()

			cm.onRestoreUnstartedFailed(firstErr)

			cm.l.mu.Lock()
			gotState := cm.l.state
			gotErr := cm.l.restoreErr
			gotRestorer := cm.restorer
			cm.l.mu.Unlock()
			if gotState != state || gotErr != nil || gotRestorer != r {
				t.Errorf("state=%v: got state=%v err=%v restorerMatch=%t", state, gotState, gotErr, gotRestorer == r)
			}
		}
	})

	t.Run("OnRestoreDoneNoOpOutsideRestoringStarted", func(t *testing.T) {
		for _, state := range []loaderState{created, restoringUnstarted, restoreFailed} {
			l, cm, r := newSyntheticRestoringManager()
			l.mu.Lock()
			l.state = state
			if state == restoreFailed {
				l.restoreErr = firstErr
			}
			l.mu.Unlock()

			cm.onRestoreDone(sentryapi.Savings{})

			cm.l.mu.Lock()
			gotState := cm.l.state
			gotRestorer := cm.restorer
			cm.l.mu.Unlock()
			if gotState != state || gotRestorer != r {
				t.Errorf("state=%v: got state=%v restorerMatch=%t", state, gotState, gotRestorer == r)
			}
		}
	})
}
