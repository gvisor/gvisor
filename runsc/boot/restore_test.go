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
	"testing"
	"testing/synctest"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/control/controlapi"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
)

func TestCheckpointAdmissionBeforeOutput(t *testing.T) {
	for _, state := range []loaderState{created, restoringPreparing, restoringUnstarted} {
		t.Run(state.String(), func(t *testing.T) {
			l := &Loader{k: &kernel.Kernel{}, state: atomicbitops.FromUint32(uint32(state))}
			// Invalid output options would notify guest waiters if conversion
			// happened before admission.
			if err := l.save(&controlapi.SaveOpts{}); !errors.Is(err, linuxerr.EBUSY) {
				t.Fatalf("checkpoint in state %s: got %v, want EBUSY", state, err)
			}
			if got := l.k.CheckpointGen().Count; got != 0 {
				t.Errorf("checkpoint generation = %d, want 0", got)
			}
		})
	}
}

// Builds a Loader parked in restoringStarted with its restore condvar ready.
func newRestoringStartedLoader() (*Loader, *containerManager) {
	l := &Loader{
		k:     &kernel.Kernel{},
		state: atomicbitops.FromUint32(uint32(restoringStarted)),
	}
	l.restoreDone = sync.NewCond(&l.mu)
	l.startupHeapReleasePending.Store(true)
	return l, &containerManager{l: l}
}

// Verifies EBUSY skips CheckpointGen while checkpoint cleanup is pending.
func TestCheckpointAwaitingResumeSkipsCheckpointGen(t *testing.T) {
	l := &Loader{
		k:               &kernel.Kernel{},
		state:           atomicbitops.FromUint32(uint32(started)),
		checkpointPhase: atomicbitops.FromUint32(uint32(checkpointAwaitingResume)),
	}
	if err := l.save(&controlapi.SaveOpts{}); !errors.Is(err, linuxerr.EBUSY) {
		t.Fatalf("save while awaiting resume: got %v, want EBUSY", err)
	}
	if got := l.k.CheckpointGen().Count; got != 0 {
		t.Errorf("checkpoint generation = %d, want 0", got)
	}
}

// Verifies save waits for active restore instead of rejecting with EBUSY.
func TestSaveInRestoringStartedWaitsForRestore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, cm := newRestoringStartedLoader()

		// Start save in restoringStarted; it blocks until restore ends.
		saveErr := make(chan error, 1)
		go func() {
			saveErr <- l.save(&controlapi.SaveOpts{})
		}()
		synctest.Wait()
		select {
		case err := <-saveErr:
			t.Fatalf("save() returned before restore finished: %v", err)
		default:
		}

		// Failing restore unblocks save and keeps CheckpointGen at 0.
		wantErr := errors.New("restore boom")
		cm.onRestoreFailed(wantErr)
		if err := <-saveErr; err != wantErr {
			t.Fatalf("save() = %v, want %v", err, wantErr)
		}
		if got := l.k.CheckpointGen().Count; got != 0 {
			t.Errorf("checkpoint generation = %d, want 0", got)
		}
	})
}

// Verifies admitCheckpoint waits in restoringStarted until restore finishes.
func TestAdmitCheckpointUnblocksOnRestoreDone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, cm := newRestoringStartedLoader()

		// Block admission in restoringStarted until restore succeeds.
		admitErr := make(chan error, 1)
		go func() {
			l.saveMu.Lock()
			defer l.saveMu.Unlock()
			admitErr <- l.admitCheckpoint()
		}()
		synctest.Wait()
		select {
		case err := <-admitErr:
			t.Fatalf("admitCheckpoint() returned before restore done: %v", err)
		default:
		}

		// Completing restore must unblock admission with nil.
		cm.onRestoreDone(sentryapi.Savings{})
		if err := <-admitErr; err != nil {
			t.Fatalf("admitCheckpoint() = %v, want nil", err)
		}
	})
}

// Verifies guestCheckpointBusy distinguishes busy state from exhausted FDs.
func TestGuestCheckpointBusy(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state loaderState
		phase checkpointPhase
		want  error
	}{
		{
			name:  "active_save_returns_EBUSY",
			state: started,
			phase: checkpointSaving,
			want:  linuxerr.EBUSY,
		},
		{
			name:  "awaiting_resume_returns_EBUSY",
			state: started,
			phase: checkpointAwaitingResume,
			want:  linuxerr.EBUSY,
		},
		{
			name:  "restoring_ready_returns_EBUSY",
			state: restoringReady,
			phase: checkpointIdle,
			want:  linuxerr.EBUSY,
		},
		{
			name:  "idle_exhausted_returns_ENXIO",
			state: started,
			phase: checkpointIdle,
			want:  linuxerr.ENXIO,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := &Loader{
				state:           atomicbitops.FromUint32(uint32(tc.state)),
				checkpointPhase: atomicbitops.FromUint32(uint32(tc.phase)),
			}
			if got := l.guestCheckpointBusy(); !errors.Is(got, tc.want) {
				t.Errorf("guestCheckpointBusy() = %v, want %v", got, tc.want)
			}
		})
	}
}

// Verifies SaveAsync does not block on pauseMu during Pause or PostResume.
func TestSaveAsyncDoesNotBlockOnPauseMu(t *testing.T) {
	for _, tc := range []struct {
		name       string
		holdSaveMu bool
		phase      checkpointPhase
		want       error
	}{
		{
			name:  "pause_holds_pauseMu",
			phase: checkpointIdle,
			want:  linuxerr.ENXIO,
		},
		{
			name:       "post_resume_holds_saveMu_and_pauseMu",
			holdSaveMu: true,
			phase:      checkpointAwaitingResume,
			want:       linuxerr.EBUSY,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := &Loader{
				state:           atomicbitops.FromUint32(uint32(started)),
				checkpointPhase: atomicbitops.FromUint32(uint32(tc.phase)),
			}
			// Hold Pause or runPostResume locks across SaveAsync.
			if tc.holdSaveMu {
				l.saveMu.Lock()
				defer l.saveMu.Unlock()
			}
			l.pauseMu.Lock()
			defer l.pauseMu.Unlock()

			if got := l.SaveAsync(); !errors.Is(got, tc.want) {
				t.Errorf("SaveAsync() = %v, want %v", got, tc.want)
			}
		})
	}
}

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
