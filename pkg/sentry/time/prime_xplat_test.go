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
	"sync"
	"testing"
	stdtime "time"
)

// fakePrimedRefClocks is a referenceClocks implementation backed by in-memory
// counters, so tests drive monotonic/realtime/raw clocks deterministically
// without real time.
type fakePrimedRefClocks struct {
	mu       sync.Mutex
	cycles   TSCValue
	monoNS   ReferenceNS
	sleepNS  ReferenceNS
	realNS   ReferenceNS
	rawNS    ReferenceNS
	overhead TSCValue
}

// Cycles implements referenceClocks.Cycles.
func (f *fakePrimedRefClocks) Cycles() TSCValue {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cycles
}

// Sample implements referenceClocks.Sample.
func (f *fakePrimedRefClocks) Sample(c ClockID) (sample, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	before := f.cycles
	f.cycles += f.overhead
	after := f.cycles
	var ref ReferenceNS
	switch c {
	case Monotonic:
		ref = f.monoNS
	case Boottime:
		ref = f.monoNS + f.sleepNS
	case Realtime:
		ref = f.realNS
	case MonotonicRaw:
		ref = f.rawNS
	default:
		ref = f.monoNS
	}
	return sample{before: before, after: after, ref: ref}, nil
}

// advance moves all reference domains forward by dt at freq Hz.
func (f *fakePrimedRefClocks) advance(dt stdtime.Duration, freq uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.advanceNS(dt, freq)
}

// advanceNS is advance without taking f.mu; callers hold it.
func (f *fakePrimedRefClocks) advanceNS(dt stdtime.Duration, freq uint64) {
	ns := dt.Nanoseconds()
	f.monoNS += ReferenceNS(ns)
	f.realNS += ReferenceNS(ns)
	f.rawNS += ReferenceNS(ns)
	f.cycles += TSCValue((uint64(ns) * freq) / uint64(stdtime.Second.Nanoseconds()))
}

// advanceMonoOnly moves the monotonic domain forward by dt at freq Hz,
// simulating NTP frequency slewing on CLOCK_MONOTONIC while raw and realtime
// wall time keep their prior reading.
func (f *fakePrimedRefClocks) advanceMonoOnly(dt stdtime.Duration, freq uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ns := dt.Nanoseconds()
	f.monoNS += ReferenceNS(ns)
	f.cycles += TSCValue((uint64(ns) * freq) / uint64(stdtime.Second.Nanoseconds()))
}

// stepRealtime shifts only the realtime reference by delta, simulating an NTP
// step on CLOCK_REALTIME while monotonic and raw keep their prior reading.
func (f *fakePrimedRefClocks) stepRealtime(delta stdtime.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.realNS += ReferenceNS(delta.Nanoseconds())
}

// newFakeCalibratedClocks builds a CalibratedClocks whose samplers collect
// from fake instead of the host clock.
func newFakeCalibratedClocks(fake *fakePrimedRefClocks, monotonicRaw bool) *CalibratedClocks {
	mk := func(id ClockID) *CalibratedClock {
		return &CalibratedClock{
			ref: &sampler{
				clockID:  id,
				clocks:   fake,
				overhead: defaultOverheadCycles,
			},
		}
	}
	cc := &CalibratedClocks{
		monotonic: mk(Monotonic),
		realtime:  mk(Realtime),
	}
	if monotonicRaw {
		cc.monotonicRaw = mk(MonotonicRaw)
	}
	return cc
}

// TestPrimeClockWithKnownFreqAndErrorAdjustContinuity verifies that on the
// first Update a clock primed by a known frequency also primes realtime (and
// raw only when the frequency is a hardware counter rate), and that the next
// ordinary Update refines parameters without a monotonic jump at the handoff.
func TestPrimeClockWithKnownFreqAndErrorAdjustContinuity(t *testing.T) {
	const trueFreq = 24_000_000
	const seedFreq = trueFreq + trueFreq/2000
	fake := &fakePrimedRefClocks{
		cycles:   1_000_000,
		monoNS:   5_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		rawNS:    5_000_000_000,
		overhead: 2,
	}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, true), seedFreq)

	res1 := p.Update(true)
	if !res1.MonotonicOk || !res1.RealtimeOk || !res1.MonotonicRawOk {
		t.Fatalf("first Update not immediately primed: mono=%v real=%v raw=%v",
			res1.MonotonicOk, res1.RealtimeOk, res1.MonotonicRawOk)
	}
	if res1.Monotonic.Frequency != seedFreq || res1.Realtime.Frequency != seedFreq || res1.MonotonicRaw.Frequency != seedFreq {
		t.Fatalf("seeded frequencies = (%d, %d, %d), want %d",
			res1.Monotonic.Frequency, res1.Realtime.Frequency, res1.MonotonicRaw.Frequency, seedFreq)
	}

	fake.advance(stdtime.Second, trueFreq)
	res2 := p.Update(false)
	if !res2.MonotonicOk || !res2.RealtimeOk || !res2.MonotonicRawOk {
		t.Fatalf("second Update failed: mono=%v real=%v raw=%v",
			res2.MonotonicOk, res2.RealtimeOk, res2.MonotonicRawOk)
	}
	transition := res2.Monotonic.BaseCycles
	oldT, okOld := res1.Monotonic.ComputeTime(transition)
	newT, okNew := res2.Monotonic.ComputeTime(transition)
	if !okOld || !okNew {
		t.Fatalf("ComputeTime overflow at transition: old=%v new=%v", okOld, okNew)
	}
	if oldT != newT {
		t.Fatalf("monotonic time changed at handoff: before=%d after=%d", oldT, newT)
	}
	if diff := int64(res2.Monotonic.Frequency) - int64(trueFreq); diff < -trueFreq/2000 || diff > trueFreq/2000 {
		t.Fatalf("refined frequency = %d, want within 500 ppm of %d", res2.Monotonic.Frequency, trueFreq)
	}
}

// TestPrimeClockFromBootSampleAcceptsValidIntervalAndMaintainsMonotonicity
// verifies that a first Update spanning a valid boot interval primes all
// clocks from the boot sample and that realtime adopts monotonic's frequency
// with the post-NTP-step BaseRef.
func TestPrimeClockFromBootSampleAcceptsValidIntervalAndMaintainsMonotonicity(t *testing.T) {
	const trueFreq = 3_000_000_000
	const bootFreq = trueFreq + trueFreq/2000
	fake := &fakePrimedRefClocks{
		cycles:   10_000_000,
		monoNS:   1_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		rawNS:    1_000_000_000,
		overhead: 20,
	}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, true), 0)

	fake.advance(15*stdtime.Millisecond, bootFreq)
	fake.stepRealtime(250 * stdtime.Millisecond)

	res1 := p.Update(true)
	if !res1.MonotonicOk || !res1.RealtimeOk {
		t.Fatalf("boot sample did not prime monotonic/realtime: mono=%v real=%v",
			res1.MonotonicOk, res1.RealtimeOk)
	}
	if res1.MonotonicRawOk {
		t.Fatalf("raw clock unexpectedly primed from monotonic-derived frequency: %+v", res1.MonotonicRaw)
	}
	if res1.Realtime.Frequency != res1.Monotonic.Frequency {
		t.Fatalf("realtime frequency = %d, want monotonic frequency %d",
			res1.Realtime.Frequency, res1.Monotonic.Frequency)
	}
	if diff := int64(res1.Monotonic.Frequency) - int64(trueFreq); diff < -15_000_000 || diff > 15_000_000 {
		t.Fatalf("primed frequency = %d, want within 0.5%% of %d", res1.Monotonic.Frequency, trueFreq)
	}
	expectedReal := ReferenceNS(1_700_000_000_000_000_000 + (265 * stdtime.Millisecond).Nanoseconds())
	if res1.Realtime.BaseRef != expectedReal {
		t.Fatalf("realtime BaseRef = %d, want post-NTP %d", res1.Realtime.BaseRef, expectedReal)
	}

	fake.advance(500*stdtime.Millisecond, trueFreq)
	res2 := p.Update(false)
	if !res2.MonotonicOk || !res2.RealtimeOk {
		t.Fatalf("second Update after boot prime failed: mono=%v real=%v",
			res2.MonotonicOk, res2.RealtimeOk)
	}
	transition := res2.Monotonic.BaseCycles
	oldT, okOld := res1.Monotonic.ComputeTime(transition)
	newT, okNew := res2.Monotonic.ComputeTime(transition)
	if !okOld || !okNew {
		t.Fatalf("ComputeTime overflow at handoff: old=%v new=%v", okOld, okNew)
	}
	if oldT != newT {
		t.Fatalf("monotonic time changed at handoff: before=%d after=%d", oldT, newT)
	}
}

// TestPrimeClockFromBootSampleRejectsInvalidIntervalsAndRecoversAtOneSecond
// verifies that boot intervals below minBootSampleInterval, above
// maxBootSampleAge, with cycle regression, or with too-wide sample spread do
// not prime. A sub-minimum interval leaves priming pending (so a later Update
// can still prime or recover via ordinary calibration), while a failed
// attempt at or above the minimum consumes the token so no later Update
// reseeds, and normal calibration recovers after one ApproxUpdateInterval.
func TestPrimeClockFromBootSampleRejectsInvalidIntervalsAndRecoversAtOneSecond(t *testing.T) {
	const trueFreq = 3_000_000_000

	t.Run("interval_below_2ms_minimum", func(t *testing.T) {
		fake := &fakePrimedRefClocks{cycles: 1_000_000, monoNS: 1_000_000, realNS: 1_000_000, overhead: 20}
		p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
		fake.advance(500*stdtime.Microsecond, trueFreq)
		res := p.Update(true)
		if res.MonotonicOk || res.RealtimeOk {
			t.Fatalf("expected sub-2ms interval to stay unprimed, got mono=%v real=%v", res.MonotonicOk, res.RealtimeOk)
		}
		if !p.PrimingPending() {
			t.Fatalf("expected priming to remain pending after sub-2ms interval")
		}
		fake.advance(stdtime.Second, trueFreq)
		res2 := p.Update(false)
		if !res2.MonotonicOk || !res2.RealtimeOk {
			t.Fatalf("expected 1 s fallback update to succeed, got mono=%v real=%v", res2.MonotonicOk, res2.RealtimeOk)
		}
		if p.PrimingPending() {
			t.Fatalf("expected priming to no longer be pending after ordinary calibration")
		}
		if _, ok := p.TSCSnapshot(); !ok {
			t.Fatalf("expected TSCSnapshot to be available after ordinary calibration")
		}
	})

	t.Run("early_sub_2ms_then_prime_at_15ms", func(t *testing.T) {
		fake := &fakePrimedRefClocks{cycles: 1_000_000, monoNS: 1_000_000, realNS: 1_000_000, overhead: 20}
		p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
		fake.advance(500*stdtime.Microsecond, trueFreq)
		resEarly := p.Update(true)
		if resEarly.MonotonicOk || resEarly.RealtimeOk {
			t.Fatalf("expected early sub-2ms Update to stay unprimed, got mono=%v real=%v", resEarly.MonotonicOk, resEarly.RealtimeOk)
		}
		if !p.PrimingPending() {
			t.Fatalf("expected priming to remain pending after early sub-2ms Update")
		}
		fake.advance(15*stdtime.Millisecond, trueFreq)
		resPrime := p.Update(false)
		if !resPrime.MonotonicOk || !resPrime.RealtimeOk {
			t.Fatalf("expected 15 ms Update to prime monotonic/realtime, got mono=%v real=%v", resPrime.MonotonicOk, resPrime.RealtimeOk)
		}
		if p.PrimingPending() {
			t.Fatalf("expected priming to no longer be pending after priming at 15 ms")
		}
		if _, ok := p.TSCSnapshot(); ok {
			t.Fatalf("expected TSCSnapshot to stay gated while primed parameters are provisional")
		}
		fake.advance(stdtime.Second, trueFreq)
		res2 := p.Update(false)
		if !res2.MonotonicOk || !res2.RealtimeOk {
			t.Fatalf("expected 1 s refinement Update to succeed, got mono=%v real=%v", res2.MonotonicOk, res2.RealtimeOk)
		}
		transition := res2.Monotonic.BaseCycles
		oldT, okOld := resPrime.Monotonic.ComputeTime(transition)
		newT, okNew := res2.Monotonic.ComputeTime(transition)
		if !okOld || !okNew {
			t.Fatalf("ComputeTime overflow at refinement: old=%v new=%v", okOld, okNew)
		}
		if oldT != newT {
			t.Fatalf("monotonic time changed at refinement: before=%d after=%d", oldT, newT)
		}
		if _, ok := p.TSCSnapshot(); !ok {
			t.Fatalf("expected TSCSnapshot to be available after refinement")
		}
	})

	t.Run("interval_above_10s_maximum", func(t *testing.T) {
		fake := &fakePrimedRefClocks{cycles: 1_000_000, monoNS: 1_000_000, realNS: 1_000_000, overhead: 20}
		p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
		fake.advance(11*stdtime.Second, trueFreq)
		res := p.Update(true)
		if res.MonotonicOk || res.RealtimeOk {
			t.Fatalf("expected stale >10s interval to stay unprimed, got mono=%v real=%v", res.MonotonicOk, res.RealtimeOk)
		}
		fake.advance(stdtime.Second, trueFreq)
		res2 := p.Update(false)
		if !res2.MonotonicOk || !res2.RealtimeOk {
			t.Fatalf("expected 1 s fallback update to succeed, got mono=%v real=%v", res2.MonotonicOk, res2.RealtimeOk)
		}
	})

	t.Run("overhead_spread_above_0.5_percent", func(t *testing.T) {
		// Pick an overhead below maxOverheadCycles so lowOverheadSample
		// succeeds, while producing ~2% relative frequency spread over 2 ms.
		highOverhead := TSCValue(maxOverheadCycles / 2)
		freqForSpread := uint64(highOverhead) * 50_000
		fake := &fakePrimedRefClocks{cycles: 1_000_000, monoNS: 1_000_000, realNS: 1_000_000, overhead: 1}
		p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
		fake.overhead = highOverhead
		fake.advance(2*stdtime.Millisecond, freqForSpread)
		res := p.Update(true)
		if res.MonotonicOk || res.RealtimeOk {
			t.Fatalf("expected noisy sample to stay unprimed, got mono=%v real=%v", res.MonotonicOk, res.RealtimeOk)
		}
		fake.overhead = 1
		fake.advance(stdtime.Second, freqForSpread)
		res2 := p.Update(false)
		if !res2.MonotonicOk || !res2.RealtimeOk {
			t.Fatalf("expected 1 s fallback update to succeed, got mono=%v real=%v", res2.MonotonicOk, res2.RealtimeOk)
		}
	})

	t.Run("cycles_went_backwards", func(t *testing.T) {
		fake := &fakePrimedRefClocks{cycles: 50_000_000, monoNS: 1_000_000, realNS: 1_000_000, overhead: 20}
		p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
		fake.cycles = 10_000
		fake.monoNS += ReferenceNS((10 * stdtime.Millisecond).Nanoseconds())
		fake.realNS += ReferenceNS((10 * stdtime.Millisecond).Nanoseconds())
		res := p.Update(true)
		if res.MonotonicOk || res.RealtimeOk {
			t.Fatalf("expected backward cycles to stay unprimed, got mono=%v real=%v", res.MonotonicOk, res.RealtimeOk)
		}
		fake.advance(stdtime.Second, trueFreq)
		res2 := p.Update(false)
		if !res2.MonotonicOk || !res2.RealtimeOk {
			t.Fatalf("expected 1 s fallback update to succeed, got mono=%v real=%v", res2.MonotonicOk, res2.RealtimeOk)
		}
	})
}

func TestBootCalibrationRejectsHostSuspend(t *testing.T) {
	const freq = 3_000_000_000
	for _, active := range []stdtime.Duration{20 * stdtime.Millisecond, ApproxUpdateInterval} {
		t.Run(active.String(), func(t *testing.T) {
			fake := &fakePrimedRefClocks{}
			p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, true), 0)
			if active == ApproxUpdateInterval {
				fake.advance(stdtime.Millisecond, freq)
				p.Update(true)
			}
			fake.advance(active, freq)
			fake.sleepNS = ReferenceNS(10 * stdtime.Second)
			fake.realNS += fake.sleepNS
			fake.cycles += 10 * freq
			if res := p.Update(false); res.MonotonicOk || res.RealtimeOk || res.MonotonicRawOk || p.PrimingPending() {
				t.Fatalf("boot interval spanning suspend produced parameters or stayed pending: %+v", res)
			}
			fake.advance(500*stdtime.Millisecond, freq)
			if now, err := p.GetTime(Monotonic); err != nil || now != int64(fake.monoNS) {
				t.Fatalf("monotonic after suspend = (%d, %v), want %d", now, err, fake.monoNS)
			}
			fake.advance(500*stdtime.Millisecond, freq)
			res := p.Update(false)
			if !res.MonotonicOk || !res.RealtimeOk || !res.MonotonicRawOk || res.Monotonic.Frequency != freq || res.Realtime.Frequency != freq || res.MonotonicRaw.Frequency != freq {
				t.Fatalf("calibration after suspend = %+v, want all clocks at %d Hz", res, freq)
			}
		})
	}
}

func TestRejectedBootSampleKeepsRealtimeOnReference(t *testing.T) {
	const freq = 3_000_000_000
	for _, step := range []stdtime.Duration{20 * stdtime.Millisecond, 2 * stdtime.Second} {
		t.Run(step.String(), func(t *testing.T) {
			fake := &fakePrimedRefClocks{cycles: 20_000_000}
			p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
			fake.cycles = 0
			fake.advance(stdtime.Millisecond, freq)
			if res := p.Update(true); res.MonotonicOk || res.RealtimeOk || !p.PrimingPending() {
				t.Fatalf("early update did not leave priming pending: %+v", res)
			}
			fake.advance(4*stdtime.Millisecond, freq)
			fake.stepRealtime(step)
			if res := p.Update(false); res.MonotonicOk || res.RealtimeOk || p.PrimingPending() {
				t.Fatalf("rejected boot sample published a clock or left priming pending: %+v", res)
			}
			if snap, ok := p.TSCSnapshot(); ok {
				t.Fatalf("snapshot accepted a short realtime pair: %+v", snap)
			}
			fake.advance(stdtime.Millisecond, freq)
			if res := p.Update(true); res.RealtimeOk {
				t.Fatalf("short resume published realtime: %+v", res.Realtime)
			}
			if now, err := p.GetTime(Realtime); err != nil || now != int64(fake.realNS) {
				t.Fatalf("realtime fallback = (%d, %v), want (%d, nil)", now, err, fake.realNS)
			}
			fake.advance(ApproxUpdateInterval-stdtime.Millisecond, freq)
			if res := p.Update(false); !res.RealtimeOk || res.Realtime.Frequency != freq {
				t.Fatalf("realtime did not recover after a full interval: %+v", res)
			}
			if snap, ok := p.TSCSnapshot(); !ok || snap.Frequency != freq {
				t.Fatalf("recovered snapshot = (%+v, %v), want %d Hz", snap, ok, freq)
			}
		})
	}
}

func TestRealtimeStepAfterBootRejectionRestartsCalibration(t *testing.T) {
	const freq = 3_000_000_000
	for _, tc := range []struct {
		name  string
		delay stdtime.Duration
		step  stdtime.Duration
	}{
		{"backward", ApproxUpdateInterval, -2 * stdtime.Second},
		{"forward", ApproxUpdateInterval, 20 * stdtime.Millisecond},
		{"short_resume", 4 * stdtime.Millisecond, 2 * stdtime.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePrimedRefClocks{cycles: 20_000_000, realNS: 1_700_000_000_000_000_000}
			p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
			fake.cycles = 0
			fake.advance(4*stdtime.Millisecond, freq)
			if res := p.Update(true); res.MonotonicOk || res.RealtimeOk || p.PrimingPending() {
				t.Fatalf("boot seed was not rejected: %+v", res)
			}
			fake.stepRealtime(tc.step)
			fake.advance(tc.delay, freq)
			if res := p.Update(tc.delay < ApproxUpdateInterval); res.RealtimeOk {
				t.Fatalf("published a rate spanning a wall-clock step: %+v", res.Realtime)
			}
			if snap, ok := p.TSCSnapshot(); ok {
				t.Fatalf("snapshot spanned a wall-clock step: %+v", snap)
			}
			if got, err := p.GetTime(Realtime); err != nil || got != int64(fake.realNS) {
				t.Fatalf("realtime fallback = (%d, %v), want (%d, nil)", got, err, fake.realNS)
			}
			for range 2 {
				fake.advance(ApproxUpdateInterval, freq)
				if res := p.Update(false); !res.RealtimeOk || res.Realtime.Frequency != freq {
					t.Fatalf("expected a clean post-step calibration, got %+v", res)
				}
				if snap, ok := p.TSCSnapshot(); !ok || snap.Frequency != freq || snap.RealtimeNsec != uint64(fake.realNS) {
					t.Fatalf("post-step snapshot = (%+v, %v), want %d Hz at %d", snap, ok, freq, fake.realNS)
				}
			}
		})
	}
}

func TestPrimeClockProvisionalSaveResumePreservesMonotonicity(t *testing.T) {
	const trueFreq = 3_000_000_000
	tests := []struct {
		name        string
		bootFreq    uint64
		resumeAfter stdtime.Duration
	}{
		{"fast_boot_freq", trueFreq + trueFreq/250, 500 * stdtime.Millisecond},
		{"slow_boot_freq", trueFreq - trueFreq/250, 500 * stdtime.Millisecond},
		{"slow_crosses_one_second", trueFreq - trueFreq/500, 999500 * stdtime.Microsecond},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePrimedRefClocks{
				cycles:   10_000_000,
				monoNS:   1_000_000_000,
				realNS:   1_700_000_000_000_000_000,
				rawNS:    1_000_000_000,
				overhead: 20,
			}
			p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, true), 0)

			fake.advance(15*stdtime.Millisecond, tc.bootFreq)
			res1 := p.Update(true)
			if !res1.MonotonicOk || !res1.RealtimeOk {
				t.Fatalf("boot sample did not prime monotonic/realtime: mono=%v real=%v",
					res1.MonotonicOk, res1.RealtimeOk)
			}
			if _, ok := p.TSCSnapshot(); ok {
				t.Fatalf("expected TSCSnapshot to be gated while primed parameters are provisional")
			}

			fake.advance(tc.resumeAfter-stdtime.Millisecond, trueFreq)
			lastRead, ok := res1.Monotonic.ComputeTime(fake.Cycles())
			if !ok {
				t.Fatal("provisional monotonic read overflowed")
			}
			if _, ok := p.TSCSnapshot(); ok {
				t.Fatalf("expected TSCSnapshot to stay gated while provisional")
			}

			fake.advance(stdtime.Millisecond, trueFreq)
			res2 := p.Update(true)
			if !res2.MonotonicOk || !res2.RealtimeOk {
				t.Fatalf("save-resume Update failed: mono=%v real=%v",
					res2.MonotonicOk, res2.RealtimeOk)
			}
			transition := res2.Monotonic.BaseCycles
			oldT, okOld := res1.Monotonic.ComputeTime(transition)
			newT, okNew := res2.Monotonic.ComputeTime(transition)
			if !okOld || !okNew {
				t.Fatalf("ComputeTime overflow at save-resume handoff: old=%v new=%v", okOld, okNew)
			}
			if newT < lastRead {
				t.Errorf("vDSO monotonic time regressed across resume: before=%d after=%d", lastRead, newT)
			}
			if oldT != newT {
				t.Fatalf("monotonic time changed at save-resume handoff (backward jump): before=%d after=%d", oldT, newT)
			}
			if _, ok := p.TSCSnapshot(); !ok {
				t.Fatalf("expected TSCSnapshot to be available after save-resume Update")
			}
		})
	}
}

func TestResumeDuringBootCorrection(t *testing.T) {
	const freq = 3_000_000_000
	for _, seed := range []uint64{freq - freq/500, freq + freq/500} {
		fake := &fakePrimedRefClocks{}
		p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
		fake.advance(15*stdtime.Millisecond, seed)
		if res := p.Update(true); !res.MonotonicOk {
			t.Fatalf("failed to prime monotonic with %d Hz", seed)
		}
		fake.advance(ApproxUpdateInterval, freq)
		res := p.Update(false)
		if !res.MonotonicOk || res.Monotonic.BaseRef == fake.monoNS {
			t.Fatalf("expected active boot correction, got %+v", res)
		}
		for i, delay := range []stdtime.Duration{10 * stdtime.Millisecond, 10 * stdtime.Millisecond, 2 * ApproxUpdateInterval} {
			fake.advance(delay, freq)
			before, ok := res.Monotonic.ComputeTime(fake.Cycles())
			if !ok {
				t.Fatal("monotonic read overflowed before pause")
			}
			if i != 0 {
				p.RecordPause()
			}
			fake.advance(stdtime.Millisecond, freq)
			want, ok := res.Monotonic.ComputeTime(fake.Cycles())
			res = p.Update(true)
			if !ok || !res.MonotonicOk || int64(res.Monotonic.BaseRef) != want || want < before {
				t.Fatalf("resume with seed %d Hz: before=%d, got %+v, want continuous time %d", seed, before, res.Monotonic, want)
			}
		}
	}
}

func TestIdleWakeRebasesBootCorrection(t *testing.T) {
	const freq = 3_000_000_000
	for _, idle := range []stdtime.Duration{ApproxUpdateInterval, 60 * stdtime.Second, 180 * stdtime.Second} {
		t.Run(idle.String(), func(t *testing.T) {
			fake := &fakePrimedRefClocks{}
			p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
			fake.advance(15*stdtime.Millisecond, freq-freq/500)
			if res := p.Update(true); !res.MonotonicOk {
				t.Fatal("failed to prime monotonic")
			}
			fake.advance(ApproxUpdateInterval, freq)
			if res := p.Update(false); !res.MonotonicOk || res.Monotonic.BaseRef == fake.monoNS {
				t.Fatalf("expected active boot correction, got %+v", res)
			}
			for range idle / stdtime.Second {
				fake.advance(stdtime.Second, freq)
			}
			res := p.Update(true)
			if !res.MonotonicOk || res.Monotonic.BaseRef != fake.monoNS || res.Monotonic.Frequency != freq {
				t.Fatalf("idle wake = %+v, want ready at %d ns and %d Hz", res, fake.monoNS, freq)
			}
			fake.advance(500*stdtime.Millisecond, freq)
			if got, ok := res.Monotonic.ComputeTime(fake.Cycles()); !ok || got != int64(fake.monoNS) {
				t.Fatalf("monotonic after wake = (%d, %v), want %d ns", got, ok, fake.monoNS)
			}
		})
	}
}

func TestTSCSnapshotUsesMeasuredRateDuringBootCorrection(t *testing.T) {
	const freq = 3_000_000_000
	fake := &fakePrimedRefClocks{realNS: 1_700_000_000_000_000_000}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
	fake.advance(15*stdtime.Millisecond, freq-freq/500)
	if res := p.Update(true); !res.RealtimeOk {
		t.Fatal("boot sample did not prime realtime")
	}
	fake.advance(ApproxUpdateInterval, freq)
	res := p.Update(false)
	if !res.RealtimeOk || res.Realtime.Frequency == freq || res.Realtime.BaseRef == fake.realNS {
		t.Fatalf("expected realtime to be correcting boot drift, got %+v", res)
	}
	want := TSCSnapshot{
		Cycle:        uint64(fake.Cycles()),
		RealtimeNsec: uint64(fake.realNS),
		Frequency:    freq,
	}
	if got, ok := p.TSCSnapshot(); !ok || got != want {
		t.Fatalf("snapshot during correction = (%+v, %v), want (%+v, true)", got, ok, want)
	}
}

func TestTSCSnapshotRejectsSingleSampleAtCapture(t *testing.T) {
	const freq = 24_000_000
	fake := &fakePrimedRefClocks{}
	inner := newFakeCalibratedClocks(fake, false)
	p := newPrimedCalibratedClocks(inner, freq)
	if _, ok := p.TSCSnapshot(); ok {
		t.Fatal("unready realtime clock yielded a snapshot")
	}
	if res := p.Update(true); !res.RealtimeOk {
		t.Fatal("first update did not seed realtime")
	}
	if snap, ok := inner.TSCSnapshot(); ok {
		t.Fatalf("snapshot capture accepted a single realtime sample: %+v", snap)
	}
	fake.advance(ApproxUpdateInterval, freq)
	p.Update(false)
	if snap, ok := p.TSCSnapshot(); !ok || snap.Frequency != freq {
		t.Fatalf("calibrated snapshot = (%+v, %v), want %d Hz", snap, ok, freq)
	}
	inner.realtime.reset("synthetic reset")
	if snap, ok := p.TSCSnapshot(); ok {
		t.Fatalf("reset realtime clock yielded a stale snapshot: %+v", snap)
	}
}

// TestPrimingTokenConsumedOnReadyFirstUpdate verifies that the priming token
// is consumed even when the inner clocks are already calibrated on the first
// Update, so a later reset is never re-primed.
func TestPrimingTokenConsumedOnReadyFirstUpdate(t *testing.T) {
	const trueFreq = 24_000_000
	fake := &fakePrimedRefClocks{
		cycles:   1_000_000,
		monoNS:   5_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		overhead: 2,
	}
	inner := newFakeCalibratedClocks(fake, false)
	// Pre-calibrate monotonic with two real samples so its first Update inside
	// the wrapper returns ready, exercising the token-consumed-on-ready path.
	for i := range 2 {
		fake.advance(stdtime.Second, trueFreq)
		if _, ok := inner.monotonic.Update(false); i == 1 && !ok {
			t.Fatalf("pre-calibration Update %d did not ready monotonic", i)
		}
	}
	p := newPrimedCalibratedClocks(inner, trueFreq)

	res1 := p.Update(true)
	if !res1.MonotonicOk {
		t.Fatalf("expected pre-calibrated monotonic to report ready, got %+v", res1.Monotonic)
	}

	// Force a reset on monotonic; with the token consumed, the next Update must
	// fall back to normal two-sample calibration rather than re-priming.
	p.inner.monotonic.reset("synthetic reset")
	fake.advance(100*stdtime.Millisecond, trueFreq)
	res2 := p.Update(false)
	if res2.MonotonicOk {
		t.Fatalf("expected reset monotonic to require normal recalibration, got ready params %+v", res2.Monotonic)
	}
}

// TestPrimingTokenConsumedWhenFirstUpdateFails verifies that a failed first
// Update with an interval at or above the minimum boot-sample interval (inner
// returns unready and no valid boot sample / known frequency) still consumes
// the token, so a later Update cannot seed.
func TestPrimingTokenConsumedWhenFirstUpdateFails(t *testing.T) {
	const trueFreq = 3_000_000_000
	fake := &fakePrimedRefClocks{cycles: 1_000_000, monoNS: 1_000_000, realNS: 1_000_000, overhead: 20}
	// knownFreq == 0 forces the amd64-style boot-sample path; with an 11 s
	// span (> maxBootSampleAge) the first Update leaves clocks unready yet
	// consumes the token.
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
	fake.advance(11*stdtime.Second, trueFreq)
	res1 := p.Update(true)
	if res1.MonotonicOk || res1.RealtimeOk {
		t.Fatalf("expected first Update to stay unprimed, got mono=%v real=%v", res1.MonotonicOk, res1.RealtimeOk)
	}
	if p.PrimingPending() {
		t.Fatalf("expected failed >=2ms priming attempt to clear priming pending")
	}
	// Advance well past minBootSampleInterval; the token is gone so no seed.
	// Reset samplers so ordinary calibration cannot complete on this call,
	// isolating token consumption.
	p.inner.monotonic.ref.Reset()
	p.inner.realtime.ref.Reset()
	fake.advance(15*stdtime.Millisecond, trueFreq)
	res2 := p.Update(false)
	if res2.MonotonicOk || res2.RealtimeOk {
		t.Fatalf("consumed token allowed a later prime: mono=%v real=%v", res2.MonotonicOk, res2.RealtimeOk)
	}
	if p.PrimingPending() {
		t.Fatalf("expected priming to remain not pending after consumed token")
	}
}

// TestPrimeClockResetAfterPrimingReturnsToNormalRecovery verifies that after
// a successful primed first Update, a reset clock recovers through ordinary
// two-sample calibration at ApproxUpdateInterval rather than re-priming.
func TestPrimeClockResetAfterPrimingReturnsToNormalRecovery(t *testing.T) {
	const trueFreq = 24_000_000
	fake := &fakePrimedRefClocks{
		cycles:   1_000_000,
		monoNS:   1_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		overhead: 2,
	}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), trueFreq)
	if res := p.Update(true); !res.MonotonicOk || !res.RealtimeOk {
		t.Fatalf("initial prime failed: %+v", res)
	}
	// Simulate an upstream reset on monotonic.
	p.inner.monotonic.reset("synthetic reset")
	// First Update after reset collects one sample; must not be ready.
	fake.advance(100*stdtime.Millisecond, trueFreq)
	res := p.Update(false)
	if res.MonotonicOk {
		t.Fatalf("reset monotonic unexpectedly ready after single sample: %+v", res.Monotonic)
	}
	// After a full ApproxUpdateInterval the second sample completes normal
	// calibration.
	fake.advance(stdtime.Second, trueFreq)
	res2 := p.Update(false)
	if !res2.MonotonicOk || !res2.RealtimeOk {
		t.Fatalf("normal recovery after reset failed: mono=%v real=%v", res2.MonotonicOk, res2.RealtimeOk)
	}
}

// TestNewPrimedCalibratedClocksConcurrentReadAndUpdate exercises concurrent
// GetTime readers alongside serialized Update calls, the production
// serialization precondition (Timekeeper.updateMu).
func TestNewPrimedCalibratedClocksConcurrentReadAndUpdate(t *testing.T) {
	p := NewPrimedCalibratedClocks(false)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if _, err := p.GetTime(Monotonic); err != nil {
						t.Errorf("GetTime(Monotonic): %v", err)
						return
					}
					if _, err := p.GetTime(Realtime); err != nil {
						t.Errorf("GetTime(Realtime): %v", err)
						return
					}
					_, _ = p.TSCSnapshot()
				}
			}
		}()
	}
	for i := range 10 {
		_ = p.Update(i == 0)
	}
	close(stop)
	wg.Wait()
}
