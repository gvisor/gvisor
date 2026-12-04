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

package container

import (
	"slices"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/pkg/timing"
	"gvisor.dev/gvisor/runsc/config"
)

// TestMinimalBoot verifies that booting a container via the `runsc` CLI with
// --boot-times-log exports a startup timeline with ordered timestamps across
// all boot phases, bracketed by host-side CLI timestamps, and a child timeline
// for the root container.
func TestMinimalBoot(t *testing.T) {
	root := setupMinimalRootfs(t)
	for _, bc := range bootConfigs(t, func() *config.Config { return testutil.TestConfig(t) }) {
		t.Run(bc.Name, func(t *testing.T) {
			res := bootMinimal(t, *bc.Conf, root)
			tl := res.tl
			if tl.Start.IsZero() || tl.End.IsZero() {
				t.Fatalf("startup timeline %q has zero bounds: Start=%v End=%v", tl.Name, tl.Start, tl.End)
			}
			if !tl.Start.After(res.createExecStart) {
				t.Errorf("Start (%v) is not after createExecStart (%v)", tl.Start, res.createExecStart)
			}
			if !res.startExecEnd.After(res.createExecStart) {
				t.Errorf("startExecEnd (%v) is not after createExecStart (%v)", res.startExecEnd, res.createExecStart)
			}
			prev := tl.Start
			for _, name := range []string{
				"Go code running",
				"creating loader",
				"loader created",
				"start signal received",
				"kernel started",
			} {
				when, err := tl.Reached(name)
				if err != nil {
					t.Fatal(err)
				}
				if !when.After(prev) {
					t.Errorf("midpoint %q (%v) is not after previous timestamp (%v)", name, when, prev)
				}
				prev = when
			}
			if tl.End.Before(prev) {
				t.Errorf("End (%v) is before last midpoint (%v)", tl.End, prev)
			}
			if !res.startExecEnd.After(prev) {
				t.Errorf("startExecEnd (%v) is not after last midpoint (%v)", res.startExecEnd, prev)
			}
			if !slices.ContainsFunc(tl.Children, func(c timing.ExportedTimeline) bool {
				return c.Name == "root container"
			}) {
				t.Errorf("startup timeline has no %q child timeline; got %+v", "root container", tl.Children)
			}

			allPhases := append([]bootPhase{{name: "Boot", metric: e2eBootTime}}, bootPhases...)
			for _, phase := range allPhases {
				d, err := phase.metric(res)
				if err != nil {
					t.Errorf("phase %s: %v", phase.name, err)
					continue
				}
				if d <= 0 {
					t.Errorf("phase %s = %v, want > 0", phase.name, d)
				}
			}
		})
	}
}

// TestValidateTimeline verifies that validateTimeline accepts valid timelines
// and rejects nil timelines, zero bounds, and root or nested InvalidReason.
func TestValidateTimeline(t *testing.T) {
	base := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	valid := &timing.ExportedTimeline{
		Name:  "runsc boot",
		Start: base,
		End:   base.Add(time.Millisecond),
	}
	if err := validateTimeline(valid); err != nil {
		t.Errorf("validateTimeline(valid) = %v, want nil", err)
	}
	for _, tc := range []struct {
		name string
		tl   *timing.ExportedTimeline
	}{
		{name: "nil_timeline"},
		{name: "zero_start", tl: &timing.ExportedTimeline{End: base}},
		{name: "zero_end", tl: &timing.ExportedTimeline{Start: base}},
		{name: "invalid_reason", tl: &timing.ExportedTimeline{Start: base, End: base, InvalidReason: "aborted"}},
		{name: "child_invalid_reason", tl: &timing.ExportedTimeline{
			Start: base,
			End:   base.Add(time.Millisecond),
			Children: []timing.ExportedTimeline{{
				Name:          "root container",
				Start:         base,
				End:           base.Add(time.Millisecond),
				InvalidReason: "aborted",
			}},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateTimeline(tc.tl); err == nil {
				t.Errorf("validateTimeline(%s) = nil, want error", tc.name)
			}
		})
	}
}

// TestReportTimes verifies mean and percentile reporting on valid samples and
// confirms that non-positive durations, missing midpoints, nil timelines, and
// zero outer timestamps fail the benchmark.
func TestReportTimes(t *testing.T) {
	base := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)

	t.Run("multi_sample_mean_and_percentiles", func(t *testing.T) {
		durations := []time.Duration{
			10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond,
			10 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond,
			30 * time.Millisecond, 40 * time.Millisecond, 50 * time.Millisecond,
			100 * time.Millisecond, 150 * time.Millisecond,
		}
		results := make([]bootResult, 0, len(durations))
		for _, d := range durations {
			results = append(results, bootResult{createExecStart: base, startExecEnd: base.Add(d)})
		}
		res := testing.Benchmark(func(b *testing.B) {
			reportTimes(b, "Boot", results, e2eBootTime)
		})
		if res.N == 0 {
			t.Fatalf("expected benchmark to succeed, got N=0")
		}
		if got, want := res.Extra["ns/op"], float64(40*time.Millisecond); got != want {
			t.Errorf("Extra[ns/op] = %g, want %g", got, want)
		}
		if got, want := res.Extra["p50.ns"], float64(20*time.Millisecond); got != want {
			t.Errorf("Extra[p50.ns] = %g, want %g", got, want)
		}
		if got, want := res.Extra["p90.ns"], float64(100*time.Millisecond); got != want {
			t.Errorf("Extra[p90.ns] = %g, want %g", got, want)
		}
	})

	for _, tc := range []struct {
		name    string
		phase   string
		results []bootResult
		metric  func(bootResult) (time.Duration, error)
	}{
		{
			name:  "negative_duration_fails",
			phase: "RunscCreate",
			results: []bootResult{{
				createExecStart: base.Add(5 * time.Millisecond),
				tl:              &timing.ExportedTimeline{Start: base},
			}},
			metric: runscCreateTime,
		},
		{
			name:  "zero_duration_fails",
			phase: "RunscCreate",
			results: []bootResult{{
				createExecStart: base,
				tl:              &timing.ExportedTimeline{Start: base},
			}},
			metric: runscCreateTime,
		},
		{
			name:  "mixed_sign_negative_fails",
			phase: "RunscCreate",
			results: []bootResult{
				{createExecStart: base, tl: &timing.ExportedTimeline{Start: base.Add(10 * time.Millisecond)}},
				{createExecStart: base.Add(5 * time.Millisecond), tl: &timing.ExportedTimeline{Start: base}},
			},
			metric: runscCreateTime,
		},
		{
			name:  "missing_midpoint_fails",
			phase: "New",
			results: []bootResult{{
				tl: &timing.ExportedTimeline{Start: base, End: base.Add(time.Millisecond)},
			}},
			metric: phaseBetween("creating loader", "loader created"),
		},
		{
			name:    "nil_timeline_fails",
			phase:   "RunscCreate",
			results: []bootResult{{createExecStart: base}},
			metric:  runscCreateTime,
		},
		{
			name:    "zero_outer_timestamps_fails",
			phase:   "Boot",
			results: []bootResult{{createExecStart: base}},
			metric:  e2eBootTime,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			completed := false
			res := testing.Benchmark(func(b *testing.B) {
				reportTimes(b, tc.phase, tc.results, tc.metric)
				completed = true
			})
			if completed || res.N != 0 {
				t.Errorf("%s should fail benchmark: completed=%t N=%d", tc.name, completed, res.N)
			}
		})
	}
}

// TestPhaseSubBenchmark verifies that sibling phase sub-benchmarks align with
// each Boot run across failed intermediate slots, evaluate each run's metric
// extractor once, and fail closed when Boot did not run.
func TestPhaseSubBenchmark(t *testing.T) {
	base := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	mkRun := func(d time.Duration) []bootResult {
		return []bootResult{{createExecStart: base, startExecEnd: base.Add(d)}}
	}

	t.Run("multi_run_alignment_and_single_eval_per_b", func(t *testing.T) {
		runs := [][]bootResult{
			mkRun(10 * time.Millisecond),
			nil, // simulates a failed intermediate Boot run
			mkRun(30 * time.Millisecond),
		}
		var metricCalls int
		phase := bootPhase{
			name: "Boot",
			metric: func(r bootResult) (time.Duration, error) {
				metricCalls++
				return e2eBootTime(r)
			},
		}
		fn := newPhaseSubBenchmark(runs, phase)

		res0 := testing.Benchmark(fn)
		if res0.N == 0 {
			t.Fatalf("run 0 failed unexpectedly")
		}
		if got, want := res0.Extra["ns/op"], float64(10*time.Millisecond); got != want {
			t.Errorf("run 0 ns/op = %g, want %g", got, want)
		}
		if metricCalls != 1 {
			t.Errorf("run 0 metricCalls = %d, want 1 across testing.B re-entries", metricCalls)
		}

		res1 := testing.Benchmark(fn)
		if res1.N != 0 {
			t.Errorf("run 1 with nil slot succeeded with N=%d, want failure", res1.N)
		}

		res2 := testing.Benchmark(fn)
		if res2.N == 0 {
			t.Fatalf("run 2 failed unexpectedly")
		}
		if got, want := res2.Extra["ns/op"], float64(30*time.Millisecond); got != want {
			t.Errorf("run 2 ns/op = %g, want %g", got, want)
		}
		if metricCalls != 2 {
			t.Errorf("total metricCalls = %d, want 2 across runs 0 and 2", metricCalls)
		}
	})

	t.Run("missing_boot_fails_closed", func(t *testing.T) {
		fn := newPhaseSubBenchmark(nil, bootPhase{name: "Boot", metric: e2eBootTime})
		if res := testing.Benchmark(fn); res.N != 0 {
			t.Errorf("missing Boot succeeded with N=%d, want failure", res.N)
		}
	})
}
