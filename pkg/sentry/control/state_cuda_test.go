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
	"fmt"
	"slices"
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/kernel"
)

type fakeProcState string

const (
	nvCRRunning      fakeProcState = "running"
	nvCRLocked       fakeProcState = "locked"
	nvCRCheckpointed fakeProcState = "checkpointed"
	nvCRExited       fakeProcState = "exited"
)

type opResult uint8

const (
	resultOK opResult = iota
	resultFail
	resultExit
)

// String returns the short name of a simulated cuda-checkpoint result.
func (r opResult) String() string {
	return [...]string{"ok", "fail", "exit"}[r]
}

// fakeNVCRDriver simulates NVIDIA's CUDA checkpoint FSM for one run.
type fakeNVCRDriver struct {
	t             *testing.T
	driverMajor   int
	isRestore     bool
	failFast      bool
	nextResult    func() opResult
	procs         []*kernel.ThreadGroup
	states        []fakeProcState
	stuck         []bool
	injectedErrs  []error
	hadForwardErr bool
	trace         []string
}

// runOp applies op across procs while enforcing driver, barrier, and FSM rules.
func (d *fakeNVCRDriver) runOp(procs []*kernel.ThreadGroup, op nvCROp, continueOnError bool) ([]*kernel.ThreadGroup, error) {
	d.t.Helper()
	if len(procs) == 0 {
		d.t.Errorf("runOp(%q) called with empty procs (trace=%v)", op.desc, d.trace)
		return nil, nil
	}
	if (op.desc == nvCRToggle.desc) != (d.driverMajor < 555) {
		d.t.Errorf("unexpected op %q for driver %d (trace=%v)", op.desc, d.driverMajor, d.trace)
	}
	if d.isRestore && d.hadForwardErr {
		d.t.Errorf("unexpected op %q after restore failure (trace=%v)", op.desc, d.trace)
	}
	wantContinue := d.hadForwardErr || (d.isRestore && op.desc == nvCRUnlock.desc)
	if continueOnError != wantContinue {
		d.t.Errorf("op %q continueOnError = %v, want %v (trace=%v)", op.desc, continueOnError, wantContinue, d.trace)
	}
	if (!d.isRestore && op.desc == nvCRCheckpoint.desc) || (d.isRestore && op.desc == nvCRUnlock.desc) {
		for _, s := range d.states {
			if s != nvCRLocked && s != nvCRExited {
				d.t.Errorf("lockstep violation: %s started with peer in state %s (trace=%v)", op.desc, s, d.trace)
				break
			}
		}
	}
	if !d.isRestore && op.desc == nvCRUnlock.desc {
		// Save rollback must restore checkpointed peers before unlocking.
		for i, s := range d.states {
			if s == nvCRCheckpointed && !d.stuck[i] {
				d.t.Errorf("lockstep violation: rollback unlock started with unrestored peer (trace=%v)", d.trace)
				break
			}
		}
	}

	var succeeded []*kernel.ThreadGroup
	var errs []error
	for _, p := range procs {
		idx := slices.Index(d.procs, p)
		if idx < 0 {
			d.t.Errorf("unknown proc passed to %s (trace=%v)", op.desc, d.trace)
			continue
		}
		cur := d.states[idx]
		if cur == nvCRExited {
			continue
		}
		next, ok := nextFakeProcState(cur, op.desc)
		if !ok {
			d.t.Errorf("illegal transition: %s on proc in state %s (trace=%v)", op.desc, cur, d.trace)
			continue
		}
		res := d.nextResult()
		d.trace = append(d.trace, fmt.Sprintf("%s(p%d)=%s", op.desc, idx, res))
		switch res {
		case resultExit:
			d.states[idx] = nvCRExited
		case resultFail:
			err := fmt.Errorf("step %d %s failed", len(d.trace)-1, op.desc)
			d.injectedErrs = append(d.injectedErrs, err)
			errs = append(errs, err)
			if continueOnError {
				d.stuck[idx] = true
			} else if d.failFast {
				d.hadForwardErr = true
				return succeeded, errors.Join(errs...)
			}
		case resultOK:
			d.states[idx] = next
			succeeded = append(succeeded, p)
		}
	}
	if len(errs) > 0 && !continueOnError {
		d.hadForwardErr = true
	}
	return succeeded, errors.Join(errs...)
}

// nextFakeProcState returns the valid next CUDA state for opDesc from cur.
func nextFakeProcState(cur fakeProcState, opDesc string) (fakeProcState, bool) {
	switch opDesc {
	case nvCRLock.desc:
		return nvCRLocked, cur == nvCRRunning
	case nvCRCheckpoint.desc:
		return nvCRCheckpointed, cur == nvCRLocked
	case nvCRRestore.desc:
		return nvCRLocked, cur == nvCRCheckpointed
	case nvCRUnlock.desc:
		return nvCRRunning, cur == nvCRLocked
	case nvCRToggle.desc:
		if cur == nvCRRunning {
			return nvCRCheckpointed, true
		}
		if cur == nvCRCheckpointed {
			return nvCRRunning, true
		}
	}
	return cur, false
}

// assertPostconditions verifies final proc states and error propagation.
func (d *fakeNVCRDriver) assertPostconditions(err error) {
	d.t.Helper()
	if len(d.injectedErrs) == 0 {
		if err != nil {
			d.t.Fatalf("unexpected error with no injected faults: %v (trace=%v)", err, d.trace)
		}
		want := nvCRCheckpointed
		if d.isRestore {
			want = nvCRRunning
		}
		for i, got := range d.states {
			if got != want && got != nvCRExited {
				d.t.Errorf("proc[%d] state = %s, want %s or exited (trace=%v)", i, got, want, d.trace)
			}
		}
		return
	}

	// Every injected error must be preserved in the returned error.
	for _, injected := range d.injectedErrs {
		if !errors.Is(err, injected) {
			d.t.Errorf("returned error %v missing injected error %v (trace=%v)", err, injected, d.trace)
		}
	}
	if d.isRestore && d.hadForwardErr {
		return
	}
	// After save rollback or restore unlock failure, healthy peers are running.
	for i, got := range d.states {
		if got != nvCRRunning && got != nvCRExited && !d.stuck[i] {
			d.t.Errorf("proc[%d] state = %s, want running (trace=%v)", i, got, d.trace)
		}
	}
}

// exploreFSM exhaustively runs fn over all BFS result branches for driverMajor.
func exploreFSM(t *testing.T, driverMajor int, isRestore, failFast bool, numProcs int, fn func([]*kernel.ThreadGroup, int, nvCROpFunc) error) {
	t.Helper()
	procs := make([]*kernel.ThreadGroup, numProcs)
	for i := range procs {
		procs[i] = new(kernel.ThreadGroup)
	}
	initState := nvCRRunning
	if isRestore {
		initState = nvCRCheckpointed
	}
	// Start with an empty script (all steps default to resultOK) and explore
	// every fail/exit branch queued during each run.
	queue := [][]opResult{{}}
	for len(queue) > 0 && !t.Failed() {
		script := queue[0]
		queue = queue[1:]
		step := 0
		states := make([]fakeProcState, numProcs)
		for i := range states {
			states[i] = initState
		}
		d := &fakeNVCRDriver{
			t:           t,
			driverMajor: driverMajor,
			isRestore:   isRestore,
			failFast:    failFast,
			procs:       procs,
			states:      states,
			stuck:       make([]bool, numProcs),
			nextResult: func() opResult {
				cur := step
				step++
				if cur < len(script) {
					return script[cur]
				}
				for _, alt := range []opResult{resultFail, resultExit} {
					branch := make([]opResult, cur+1)
					copy(branch, script) // unwritten steps default to resultOK
					branch[cur] = alt
					queue = append(queue, branch)
				}
				return resultOK
			},
		}
		err := fn(procs, driverMajor, d.runOp)
		if step < len(script) {
			t.Fatalf("BFS desync: consumed %d steps, script had %d", step, len(script))
		}
		d.assertPostconditions(err)
	}
}

// TestNvCROpArgv verifies CLI argument vectors built for each nvCROp.
func TestNvCROpArgv(t *testing.T) {
	tests := []struct {
		op   nvCROp
		want []string
	}{
		{op: nvCRGetState, want: []string{"cuda-checkpoint", "--get-state", "--pid", "42"}},
		{op: nvCRToggle, want: []string{"cuda-checkpoint", "--toggle", "--pid", "42"}},
		{op: nvCRLock, want: []string{"cuda-checkpoint", "--action", "lock", "--pid", "42"}},
		{op: nvCRCheckpoint, want: []string{"cuda-checkpoint", "--action", "checkpoint", "--pid", "42"}},
		{op: nvCRRestore, want: []string{"cuda-checkpoint", "--action", "restore", "--pid", "42"}},
		{op: nvCRUnlock, want: []string{"cuda-checkpoint", "--action", "unlock", "--pid", "42"}},
	}
	for _, tc := range tests {
		if got := tc.op.argv(42); !slices.Equal(got, tc.want) {
			t.Errorf("%s argv(42) = %q, want %q", tc.op.desc, got, tc.want)
		}
	}
}

// TestCheckpointFSM exhaustively verifies checkpoint phases and rollback.
func TestCheckpointFSM(t *testing.T) {
	// Explore both sequential and parallel modes across driver versions.
	for _, driverMajor := range []int{550, 555} {
		for _, failFast := range []bool{true, false} {
			for n := 0; n <= 3; n++ {
				exploreFSM(t, driverMajor, false /* isRestore */, failFast, n, checkpointProcsWithOp)
				if t.Failed() {
					return
				}
			}
		}
	}
}

// TestRestoreFSM exhaustively verifies restore and unlock transitions.
func TestRestoreFSM(t *testing.T) {
	// Explore both sequential and parallel modes across driver versions.
	for _, driverMajor := range []int{550, 555} {
		for _, failFast := range []bool{true, false} {
			for n := 0; n <= 3; n++ {
				exploreFSM(t, driverMajor, true /* isRestore */, failFast, n, restoreProcsWithOp)
				if t.Failed() {
					return
				}
			}
		}
	}
}
