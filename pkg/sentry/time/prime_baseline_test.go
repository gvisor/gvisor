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

package time

import (
	"testing"
	"time"
)

// maxReadinessUpdates bounds the Update calls spent driving a clock source to
// readiness. The unprimed source needs two samples one ApproxUpdateInterval
// apart; the bound leaves headroom without letting a stuck clock spin forever.
const maxReadinessUpdates = 4

// candidateClocks returns the clock constructor under evaluation: it returns
// NewPrimedCalibratedClocks, the production constructor used by the
// production boot path (runsc/boot/loader.go). All readiness and
// steady-state measurements use this constructor.
func candidateClocks(monotonicRawEnabled bool) Clocks {
	return NewPrimedCalibratedClocks(monotonicRawEnabled)
}

// readyStates drives c with Update calls until every tracked clock reports
// calibrated parameters, and returns the last UpdateResult and whether
// readiness was reached within maxReadinessUpdates. The first Update mirrors
// the first Timekeeper reference (parked); later updates mirror updater ticks.
func readyStates(c Clocks) (UpdateResult, bool) {
	var res UpdateResult
	for i := 0; i < maxReadinessUpdates; i++ {
		if i > 0 {
			time.Sleep(ApproxUpdateInterval)
		}
		res = c.Update(i == 0)
		if res.MonotonicOk && res.RealtimeOk && (!c.MonotonicRawEnabled() || res.MonotonicRawOk) {
			return res, true
		}
	}
	return res, false
}

// BenchmarkBaselineUpdatesToReady measures first-update calibrated-clock
// readiness for the candidate constructor in two scenarios. This is a
// controlled setup-span microbenchmark, NOT an end-to-end boot measurement:
// it varies only the span between construction-end and the first Update as
// a stand-in for setup work done elsewhere in boot.
//
// Scenarios:
//
//	immediate: delay 0 between construction-end and the first Update,
//	the short-boot regime.
//	setup20ms: fixed 20 ms sleep between construction-end and first Update,
//	as a controlled setup-span stand-in. 20 ms is chosen as
//	10x above the 2 ms floor, far below the 10 s ceiling, so the
//	span is unambiguously above any minimum sample spacing yet still
//	tiny compared with long boot setups.
//
// Each iteration constructs the clocks, applies the scenario delay, then
// drives Update at the production cadence until every clock reports
// calibrated parameters or maxReadinessUpdates is hit. This benchmark makes
// no per-arch update-count assertions; it reports observed readiness only,
// and calls b.Fatalf solely on never-ready within maxReadinessUpdates.
// Reported metrics:
//
//	ns/op: total elapsed wall time per iteration, including the scenario
//	delay and the real cadence sleeps between updates.
//	setup_span_ns: mean wall time from construction-end to first-Update-end
//	per iteration, covering the scenario delay plus the first Update cost.
//	updates_to_ready: mean Update calls needed per iteration, averaged
//	over iterations (1 for a source whose first Update is ready, more
//	otherwise).
//	ready_compute_ns: mean constructor plus Update wall time per iteration,
//	averaged over iterations with all deliberate sleeps (scenario delay
//	and cadence) excluded, so work added by priming at construction or
//	in Update cannot hide outside the timer.
func BenchmarkBaselineUpdatesToReady(b *testing.B) {
	scenarios := []struct {
		name       string
		setupDelay time.Duration
	}{
		{name: "immediate", setupDelay: 0},
		{name: "setup20ms", setupDelay: 20 * time.Millisecond},
	}
	for _, scenario := range scenarios {
		b.Run(scenario.name, func(b *testing.B) {
			var updatesSum int
			var computeSum time.Duration
			var setupSpanSum time.Duration
			var iterations int
			for b.Loop() {
				iterations++
				var readyCompute time.Duration
				var setupSpan time.Duration
				updates := 0
				var res UpdateResult
				ready := false

				// readyCompute covers construction and every Update
				// call only; the scenario delay and cadence sleeps
				// below are deliberately not added to it.
				start := time.Now()
				c := candidateClocks(false)
				constructionEnd := time.Now()
				readyCompute += constructionEnd.Sub(start)

				if scenario.setupDelay > 0 {
					time.Sleep(scenario.setupDelay)
				}

				for i := 0; i < maxReadinessUpdates && !ready; i++ {
					if i > 0 {
						time.Sleep(ApproxUpdateInterval)
					}
					start = time.Now()
					res = c.Update(i == 0)
					readyCompute += time.Since(start)
					if i == 0 {
						// Construction-end to first-Update-end
						// wall time: covers the scenario delay
						// plus the first Update cost.
						setupSpan = time.Since(constructionEnd)
					}
					updates++
					ready = res.MonotonicOk && res.RealtimeOk
				}
				if !ready {
					b.Fatalf("clock source not ready after %d updates: %+v", updates, res)
				}
				updatesSum += updates
				computeSum += readyCompute
				setupSpanSum += setupSpan
			}
			if iterations > 0 {
				b.ReportMetric(float64(setupSpanSum.Nanoseconds())/float64(iterations), "setup_span_ns")
				b.ReportMetric(float64(updatesSum)/float64(iterations), "updates_to_ready")
				b.ReportMetric(float64(computeSum.Nanoseconds())/float64(iterations), "ready_compute_ns")
			}
		})
	}
}

// BenchmarkBaselineUpdateSteadyState measures the cost of one Update call once
// the candidate clock is calibrated, which is the per-tick cost paid for the
// lifetime of the sandbox. Readiness is established by readyStates before
// timing begins, so the measured loop is identical whether or not the source
// is primed.
func BenchmarkBaselineUpdateSteadyState(b *testing.B) {
	c := candidateClocks(false)
	if _, ok := readyStates(c); !ok {
		b.Fatal("clock source did not become ready")
	}
	b.ReportAllocs()
	for b.Loop() {
		c.Update(false)
	}
}

// BenchmarkBaselineGetTime compares the cost of Clocks.GetTime in the unready
// state, which falls back to a host clock_gettime, with the cost in the ready
// state, which computes time from RDTSC and cached parameters (the same
// computation the guest VDSO performs).
//
// The unready sub-benchmark uses an explicit unprimed NewCalibratedClocks that
// is never updated. A freshly constructed clock has ready=false and no samples,
// so GetTime deterministically takes the host clock_gettime fallback regardless
// of which constructor the candidate uses; this is the syscall-vs-ready
// reference cost and does not change with the port. The ready sub-benchmark
// drives the candidate constructor until Update reports calibrated parameters,
// rather than assuming a fixed sleep is enough.
func BenchmarkBaselineGetTime(b *testing.B) {
	for _, clock := range []ClockID{Monotonic, Realtime} {
		b.Run(clock.String()+"/unready", func(b *testing.B) {
			// Explicit unprimed fallback reference; never updated.
			c := NewCalibratedClocks(false)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := c.GetTime(clock); err != nil {
					b.Fatalf("GetTime(%v): %v", clock, err)
				}
			}
		})
		b.Run(clock.String()+"/ready", func(b *testing.B) {
			c := candidateClocks(false)
			res, ok := readyStates(c)
			if !ok {
				b.Fatalf("clock source did not become ready: %+v", res)
			}
			if clock == Monotonic && !res.MonotonicOk {
				b.Fatalf("monotonic not ready: %+v", res)
			}
			if clock == Realtime && !res.RealtimeOk {
				b.Fatalf("realtime not ready: %+v", res)
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := c.GetTime(clock); err != nil {
					b.Fatalf("GetTime(%v): %v", clock, err)
				}
			}
		})
	}
}
