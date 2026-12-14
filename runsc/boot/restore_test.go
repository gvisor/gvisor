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
	"flag"
	"math"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/control/controlapi"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
)

func TestCheckpointAdmissionBeforeOutput(t *testing.T) {
	for _, state := range []loaderState{created, restoringStarted} {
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

func TestTPUPreparationRejectsOCIPause(t *testing.T) {
	l := &Loader{externalPauseCount: 1}
	err := l.withTPUPreparation(func() error {
		t.Fatal("preparation ran while OCI-paused")
		return nil
	})
	if !errors.Is(err, linuxerr.EBUSY) {
		t.Fatalf("preparation error = %v, want EBUSY", err)
	}
	// Admission must release pauseMu even on rejection.
	l.pauseMu.Lock()
	l.externalPauseCount = 0
	l.pauseMu.Unlock()
	if err := l.withTPUPreparation(func() error { return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestOCIPauseWaitsForTPUPreparation(t *testing.T) {
	// Loader tests install a seccomp filter compatible with systrap.
	platformFlag := flag.Lookup("platform")
	previous := platformFlag.Value.String()
	if err := platformFlag.Value.Set("systrap"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := platformFlag.Value.Set(previous); err != nil {
			t.Error(err)
		}
	})
	k, err := testutil.Boot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Timekeeper().Destroy)
	t.Cleanup(func() { k.GlobalInit().Release(k.SupervisorContext()) })
	l := &Loader{k: k}
	cm := &containerManager{l: l}
	started := make(chan struct{})
	release := make(chan struct{})
	releasePreparation := sync.OnceFunc(func() { close(release) })
	prepareDone := make(chan struct{})
	pauseDone := make(chan struct{})
	prepareResult := make(chan error, 1)
	pauseResult := make(chan error, 1)
	go func() {
		defer close(prepareDone)
		prepareResult <- l.withTPUPreparation(func() error {
			close(started)
			<-release
			if k.IsPaused() {
				return errors.New("kernel paused during TPU exchange")
			}
			return nil
		})
	}()
	<-started
	go func() {
		defer close(pauseDone)
		pauseResult <- cm.Pause(nil, nil)
	}()
	t.Cleanup(func() {
		releasePreparation()
		<-prepareDone
		<-pauseDone
		if k.IsPaused() {
			if err := cm.Resume(nil, nil); err != nil {
				t.Error(err)
			}
		}
	})
	// Wait until Pause is blocked directly in its mutex acquisition. Starting
	// the goroutine alone does not establish that it tried to take pauseMu.
	buf := make([]byte, 64<<10)
	deadline := time.Now().Add(10 * time.Second)
	for {
		select {
		case <-pauseDone:
			t.Fatalf("Pause returned during TPU exchange: %v", <-pauseResult)
		default:
		}
		n := runtime.Stack(buf, true)
		if n == len(buf) {
			buf = make([]byte, 2*len(buf))
			continue
		}
		blocked := false
		for _, stack := range strings.Split(string(buf[:n]), "\n\n") {
			if strings.Contains(stack, "(*containerManager).Pause(") &&
				strings.Contains(stack, "gvisor.dev/gvisor/pkg/sync.(*Mutex).Lock(") &&
				!strings.Contains(stack, "(*Kernel).Pause(") &&
				!strings.Contains(stack, "(*TaskSet).IsExiting(") {
				blocked = true
				break
			}
		}
		if blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Pause did not block on pauseMu:\n%s", buf[:n])
		}
		runtime.Gosched()
	}
	if k.IsPaused() {
		t.Fatal("kernel paused during TPU preparation")
	}
	releasePreparation()
	<-prepareDone
	if err := <-prepareResult; err != nil {
		t.Fatalf("withTPUPreparation() = %v", err)
	}
	<-pauseDone
	if err := <-pauseResult; err != nil {
		t.Fatalf("Pause() = %v", err)
	}
	if !k.IsPaused() {
		t.Error("kernel did not pause after preparation")
	}
}
