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
	mu          sync.Mutex
	cycles      TSCValue
	monoNS      ReferenceNS
	sleepNS     ReferenceNS
	realNS      ReferenceNS
	rawNS       ReferenceNS
	overhead    TSCValue
	fail        *ClockID
	beforeMono  func()
	afterMono   func()
	onRawSample func()
}

// Cycles implements referenceClocks.Cycles.
func (f *fakePrimedRefClocks) Cycles() TSCValue {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cycles
}

func (f *fakePrimedRefClocks) clockGettime(c ClockID) (ReferenceNS, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.referenceLocked(c), nil
}

func (f *fakePrimedRefClocks) referenceLocked(c ClockID) ReferenceNS {
	switch c {
	case Boottime:
		return f.monoNS + f.sleepNS
	case Realtime:
		return f.realNS
	case MonotonicRaw:
		return f.rawNS
	default:
		return f.monoNS
	}
}

// Sample implements referenceClocks.Sample.
func (f *fakePrimedRefClocks) Sample(c ClockID) (sample, error) {
	if c == Monotonic && f.beforeMono != nil {
		f.beforeMono()
	}
	if c == Monotonic && f.afterMono != nil {
		defer f.afterMono()
	}
	if c == MonotonicRaw && f.onRawSample != nil {
		f.onRawSample()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil && c == *f.fail {
		return sample{}, errOverheadTooHigh
	}
	before := f.cycles
	f.cycles += f.overhead
	return sample{before: before, after: f.cycles, ref: f.referenceLocked(c), mono: f.monoNS}, nil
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

	t.Run("zero_elapsed", func(t *testing.T) {
		fake := &fakePrimedRefClocks{monoNS: 1_000_000, overhead: 2}
		p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, true), 0)
		if res := p.Update(true); res.MonotonicOk || res.RealtimeOk || res.MonotonicRawOk || !p.PrimingPending() {
			t.Fatalf("equal monotonic reads should leave priming pending: %+v", res)
		}
		fake.advance(minBootSampleInterval, trueFreq)
		if res := p.Update(false); !res.MonotonicOk || !res.RealtimeOk || p.PrimingPending() {
			t.Fatalf("valid follow-up failed to prime the clocks: %+v", res)
		}
		if snap, ok := p.TSCSnapshot(); ok {
			t.Fatalf("follow-up should still be provisional: %+v", snap)
		}
	})

	t.Run("backward_reference", func(t *testing.T) {
		fake := &fakePrimedRefClocks{monoNS: 1_000_000, overhead: 2}
		p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
		fake.monoNS--
		if res := p.Update(true); res.MonotonicOk || res.RealtimeOk || p.PrimingPending() {
			t.Fatalf("backward monotonic sample should retire priming: %+v", res)
		}
	})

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

func TestBootCalibrationRetriesDelayedSamples(t *testing.T) {
	const freq = 3_000_000_000
	fake := &fakePrimedRefClocks{}
	delay := func() { fake.advance(20*stdtime.Microsecond, freq) }
	fake.beforeMono = sync.OnceFunc(delay)
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
	fake.advance(stdtime.Millisecond, freq)
	p.Update(true)

	fake.advance(10*stdtime.Millisecond, freq)
	fake.afterMono = sync.OnceFunc(delay)
	res := p.Update(false)
	if !res.MonotonicOk || !res.RealtimeOk || res.Monotonic.Frequency != freq || res.Realtime.Frequency != freq || res.Monotonic.BaseRef != fake.monoNS {
		t.Fatalf("prime after sampling delays = %+v, want both clocks at %d Hz with monotonic base %d", res, freq, fake.monoNS)
	}
}

func TestBootCalibrationRejectsPersistentlySlowSamples(t *testing.T) {
	const freq = 3_000_000_000
	fake := &fakePrimedRefClocks{}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
	fake.advance(10*stdtime.Millisecond, freq)
	fake.afterMono = func() { fake.advance(20*stdtime.Microsecond, freq) }
	if res := p.Update(true); res.MonotonicOk || res.RealtimeOk || p.PrimingPending() {
		t.Fatalf("unbounded boot sample produced parameters or stayed pending: %+v", res)
	}

	fake.afterMono = nil
	fake.advance(ApproxUpdateInterval, freq)
	if res := p.Update(false); !res.MonotonicOk || !res.RealtimeOk || res.Monotonic.Frequency != freq || res.Realtime.Frequency != freq {
		t.Fatalf("calibration after sampling delays = %+v, want both clocks at %d Hz", res, freq)
	}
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

func TestEarlyPrimeRetryKeepsFirstOrdinarySample(t *testing.T) {
	const freq = 3_000_000_000
	fake := &fakePrimedRefClocks{}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, true), 0)
	fake.advance(stdtime.Millisecond, freq)
	p.Update(true)
	fake.advance(500*stdtime.Microsecond, freq)
	if res := p.Update(false); !p.PrimingPending() || res.MonotonicOk || res.RealtimeOk || res.MonotonicRawOk {
		t.Fatalf("too-early retry published parameters or retired priming: %+v", res)
	}
	fake.advance(ApproxUpdateInterval-500*stdtime.Microsecond, freq)
	res := p.Update(false)
	if !res.MonotonicOk || !res.RealtimeOk || !res.MonotonicRawOk || res.MonotonicRaw.Frequency != freq {
		t.Fatalf("clocks not calibrated at original deadline: %+v", res)
	}
	if snap, ok := p.TSCSnapshot(); !ok || snap.Frequency != freq {
		t.Fatalf("snapshot at original deadline = (%+v, %v), want %d Hz", snap, ok, freq)
	}
}

func TestRawCalibrationAtMonotonicDeadline(t *testing.T) {
	const freq = 3_000_000_000
	const slew = 400 * stdtime.Microsecond
	fake := &fakePrimedRefClocks{}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, true), 0)
	fake.advance(15*stdtime.Millisecond, freq)
	if res := p.Update(true); res.MonotonicRawOk {
		t.Fatalf("raw clock was seeded from monotonic time: %+v", res)
	}
	fake.advance(ApproxUpdateInterval-slew, freq)
	fake.monoNS += ReferenceNS(slew)
	fake.realNS += ReferenceNS(slew)
	if res := p.Update(false); !res.MonotonicRawOk || res.MonotonicRaw.Frequency != freq || res.MonotonicRaw.BaseRef != fake.rawNS {
		t.Fatalf("raw clock at first tick = %+v, want %d ns at %d Hz", res, fake.rawNS, freq)
	}
}

func TestScheduledTickCalibratesDespiteMonotonicFailure(t *testing.T) {
	const freq = 3_000_000_000
	fake := &fakePrimedRefClocks{}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, true), 0)
	fake.advance(500*stdtime.Microsecond, freq)
	if res := p.Update(true); !p.PrimingPending() || res.MonotonicOk {
		t.Fatalf("first update did not leave priming pending: %+v", res)
	}
	fake.advance(ApproxUpdateInterval, freq)
	failed := Monotonic
	fake.fail = &failed
	res := p.Update(false)
	if res.MonotonicOk || !res.RealtimeOk || !res.MonotonicRawOk || res.Realtime.Frequency != freq || res.MonotonicRaw.Frequency != freq {
		t.Fatalf("monotonic failure interfered with independent calibrations: %+v", res)
	}
	if snap, ok := p.TSCSnapshot(); !ok || snap.Frequency != freq {
		t.Fatalf("snapshot at first tick = (%+v, %v), want %d Hz", snap, ok, freq)
	}
	fake.fail = nil
	fake.advance(ApproxUpdateInterval, freq)
	if res := p.Update(false); !res.MonotonicOk || res.Monotonic.Frequency != freq {
		t.Fatalf("monotonic lost its original sample: %+v", res)
	}
}

func TestPrimeSampleFailurePreservesCalibration(t *testing.T) {
	const freq = 3_000_000_000
	for _, fail := range []ClockID{Monotonic, Realtime, MonotonicRaw} {
		t.Run(fail.String(), func(t *testing.T) {
			fake := &fakePrimedRefClocks{}
			p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, true), 0)
			fake.advance(stdtime.Millisecond, freq-freq/1000)
			if res := p.Update(true); res.MonotonicOk || !p.PrimingPending() {
				t.Fatalf("early sample did not leave priming pending: %+v", res)
			}
			fake.advance(ApproxUpdateInterval-stdtime.Millisecond, freq)
			fake.fail = &fail
			res := p.Update(false)
			if fail == Monotonic && res.MonotonicOk || fail == Realtime && res.RealtimeOk || fail == MonotonicRaw && res.MonotonicRawOk {
				t.Fatalf("failed %v sample published parameters: %+v", fail, res)
			}
			if fail == MonotonicRaw && (!res.MonotonicOk || !res.RealtimeOk || res.Monotonic.BaseRef != fake.monoNS || res.Realtime.BaseRef != fake.realNS) {
				t.Fatalf("partial prime did not publish the current references: %+v", res)
			}
			if snap, ok := p.TSCSnapshot(); ok {
				t.Fatalf("snapshot accepted a short pair: %+v", snap)
			}
			fake.fail = nil
			fake.advance(stdtime.Millisecond, freq)
			res = p.Update(false)
			if !res.MonotonicOk || !res.RealtimeOk || !res.MonotonicRawOk {
				t.Fatalf("did not recover at the next scheduled tick: %+v", res)
			}
			wantSnap := TSCSnapshot{Cycle: uint64(fake.Cycles()), RealtimeNsec: uint64(fake.realNS), Frequency: freq}
			if snap, ok := p.TSCSnapshot(); !ok || snap != wantSnap {
				t.Errorf("snapshot at original deadline = (%+v, %v), want (%+v, true)", snap, ok, wantSnap)
			}
			want := int64(fake.monoNS) + stdtime.Second.Nanoseconds()
			if got, ok := res.Monotonic.ComputeTime(fake.Cycles() + freq); !ok || got != want {
				t.Errorf("monotonic projected one second from original deadline = (%d, %v), want %d", got, ok, want)
			}
		})
	}
}

func TestPrimeClockRejectsShortSecondarySamplePair(t *testing.T) {
	const freq = 3_000_000_000
	for _, tc := range []struct {
		name      string
		wantPrime bool
	}{
		{name: "valid_boot", wantPrime: true},
		{name: "rejected_boot"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePrimedRefClocks{cycles: 10_000_000}
			p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, true), 0)
			if !tc.wantPrime {
				fake.cycles = 0
			}
			fake.advance(1990*stdtime.Microsecond, freq)
			if res := p.Update(true); res.MonotonicOk || res.RealtimeOk || res.MonotonicRawOk {
				t.Fatalf("early update published parameters: %+v", res)
			}
			fake.advance(20*stdtime.Microsecond, freq)
			res := p.Update(false)
			if res.MonotonicOk != tc.wantPrime || res.RealtimeOk != tc.wantPrime || res.MonotonicRawOk {
				t.Fatalf("unexpected readiness across a 20 us pair: %+v", res)
			}
			if snap, ok := p.TSCSnapshot(); ok {
				t.Fatalf("snapshot accepted a 20 us pair: %+v", snap)
			}
			fake.advance(ApproxUpdateInterval, freq)
			res = p.Update(false)
			if !res.MonotonicRawOk || res.MonotonicRaw.Frequency != freq || !res.RealtimeOk || res.Realtime.Frequency != freq {
				t.Fatalf("secondary clocks did not recover from the fresh sample: %+v", res)
			}
			if snap, ok := p.TSCSnapshot(); !ok || snap.Frequency != freq {
				t.Fatalf("recovered snapshot = (%+v, %v), want %d Hz", snap, ok, freq)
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

func TestRealtimeFallbackWithoutCalibrationSample(t *testing.T) {
	fake := &fakePrimedRefClocks{realNS: 1_700_000_000_000_000_000, fail: new(Realtime)}
	c := newFakeCalibratedClocks(fake, false)
	if got, err := c.GetTime(Realtime); err != nil || got != int64(fake.realNS) {
		t.Fatalf("GetTime(Realtime) without a usable calibration sample = (%d, %v), want (%d, nil)", got, err, fake.realNS)
	}
}

func TestShortParkedRealtimeStepFallsBackToReference(t *testing.T) {
	const freq = 3_000_000_000
	for _, step := range []stdtime.Duration{500 * stdtime.Millisecond, -500 * stdtime.Millisecond} {
		t.Run(step.String(), func(t *testing.T) {
			fake := &fakePrimedRefClocks{realNS: 1_700_000_000_000_000_000}
			p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
			fake.advance(15*stdtime.Millisecond, freq)
			if seed := p.Update(true); !seed.RealtimeOk {
				t.Fatalf("boot sample did not seed realtime: %+v", seed)
			}
			fake.advance(10*stdtime.Millisecond, freq)
			fake.stepRealtime(step)
			res := p.Update(true)
			if res.RealtimeOk {
				t.Fatalf("short parked realtime step %v stayed ready: %+v", step, res.Realtime)
			}
			if got, err := p.GetTime(Realtime); err != nil || got != int64(fake.realNS) {
				t.Fatalf("GetTime(Realtime) after step %v = (%d, %v), want %d", step, got, err, fake.realNS)
			}
			if snap, ok := p.TSCSnapshot(); ok {
				t.Fatalf("step %v leaked into TSCSnapshot: %+v", step, snap)
			}
			fake.advance(ApproxUpdateInterval, freq)
			res = p.Update(false)
			if !res.RealtimeOk || res.Realtime.Frequency != freq {
				t.Fatalf("failed to recalibrate after step %v: %+v", step, res)
			}
			if snap, ok := p.TSCSnapshot(); !ok || snap.Frequency != freq {
				t.Fatalf("snapshot after recalibration = (%+v, %v), want %d Hz", snap, ok, freq)
			}
		})
	}

	t.Run("sub_ms_reanchors_immediately", func(t *testing.T) {
		fake := &fakePrimedRefClocks{realNS: 1_700_000_000_000_000_000}
		p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
		fake.advance(15*stdtime.Millisecond, freq)
		if seed := p.Update(true); !seed.RealtimeOk {
			t.Fatalf("boot sample did not seed realtime: %+v", seed)
		}
		fake.advance(10*stdtime.Millisecond, freq)
		fake.stepRealtime(500 * stdtime.Microsecond)
		res := p.Update(true)
		if !res.RealtimeOk || res.Realtime.BaseRef != fake.realNS {
			t.Fatalf("short parked realtime update = (%+v, %v), want BaseRef %d", res.Realtime, res.RealtimeOk, fake.realNS)
		}
		if snap, ok := p.TSCSnapshot(); ok {
			t.Fatalf("short parked realtime update produced snapshot: %+v", snap)
		}
		fake.advance(ApproxUpdateInterval-10*stdtime.Millisecond, freq)
		res = p.Update(false)
		if !res.RealtimeOk || res.Realtime.Frequency != freq {
			t.Fatalf("full interval after sub-ms parked adjustment = %+v, want %d Hz", res, freq)
		}
		if snap, ok := p.TSCSnapshot(); !ok || snap.Frequency != freq {
			t.Fatalf("snapshot = (%+v, %v), want %d Hz", snap, ok, freq)
		}
	})
}

func TestPrimeClockRejectsRealtimeStep(t *testing.T) {
	const freq = 3_000_000_000
	for _, dt := range []stdtime.Duration{20 * stdtime.Microsecond, ApproxUpdateInterval} {
		for _, step := range []stdtime.Duration{stdtime.Second, -stdtime.Second, 24 * stdtime.Hour} {
			fake := &fakePrimedRefClocks{cycles: 10_000_000, realNS: 1_700_000_000_000_000_000}
			p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, true), 0)
			fake.cycles = 0
			fake.advance(1990*stdtime.Microsecond, freq)
			p.Update(true)
			fake.advance(dt, freq)
			fake.stepRealtime(step)
			res := p.Update(false)
			if snap, ok := p.TSCSnapshot(); ok || res.RealtimeOk {
				t.Fatalf("step %v over %v produced realtime %+v, snapshot %+v", step, dt, res, snap)
			}
			fake.advance(ApproxUpdateInterval, freq)
			res = p.Update(false)
			if snap, ok := p.TSCSnapshot(); !ok || snap.Frequency != freq || !res.RealtimeOk || res.Realtime.Frequency != freq {
				t.Fatalf("step %v over %v: failed to recalibrate: %+v, %+v", step, dt, res, snap)
			}
		}
	}
}

func TestPrimeRejectsRealtimeStepWithMonotonicSeed(t *testing.T) {
	const freq = 3_000_000_000
	fake := &fakePrimedRefClocks{}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
	fake.advance(stdtime.Millisecond, freq)
	p.Update(true)
	fake.advance(15*stdtime.Millisecond, freq)
	fake.stepRealtime(stdtime.Second)
	if res := p.Update(false); !res.MonotonicOk || res.RealtimeOk {
		t.Fatalf("monotonic seed masked a realtime step: %+v", res)
	}
}

func TestShortRestorePublishesOnlyProvisionalClocks(t *testing.T) {
	const freq = 3_000_000_000
	for _, restore := range []stdtime.Duration{20 * stdtime.Millisecond, 100 * stdtime.Millisecond} {
		t.Run(restore.String(), func(t *testing.T) {
			fake := &fakePrimedRefClocks{realNS: 1_700_000_000_000_000_000}
			c := newFakeCalibratedClocks(fake, true)
			c.Update(false)
			fake.advance(restore, freq)
			res := c.Update(true)
			if !res.MonotonicOk || !res.RealtimeOk || !res.MonotonicRawOk {
				t.Fatalf("first post-load vDSO update left clocks unready: %+v", res)
			}
			for _, tc := range []struct {
				id     ClockID
				params Parameters
				base   ReferenceNS
			}{
				{Monotonic, res.Monotonic, fake.monoNS},
				{Realtime, res.Realtime, fake.realNS},
				{MonotonicRaw, res.MonotonicRaw, fake.rawNS},
			} {
				want := int64(tc.base) + stdtime.Millisecond.Nanoseconds()
				if got, ok := tc.params.ComputeTime(fake.Cycles() + freq/1000); !ok || got != want {
					t.Errorf("restored %v one millisecond later = (%d, %v), want %d", tc.id, got, ok, want)
				}
			}
			if snap, ok := c.TSCSnapshot(); ok {
				t.Errorf("short restore rate saved in snapshot: %+v", snap)
			}
			fake.advance(ApproxUpdateInterval-restore, freq)
			c.Update(false)
			if snap, ok := c.TSCSnapshot(); !ok || snap.Frequency != freq {
				t.Errorf("snapshot after a full interval = (%+v, %v), want %d Hz", snap, ok, freq)
			}
		})
	}
}

func TestShortRestoreRejectsWideSampleBrackets(t *testing.T) {
	fake := &fakePrimedRefClocks{overhead: 100}
	c := newFakeCalibratedClocks(fake, true)
	c.Update(false)
	fake.advance(10*stdtime.Millisecond, 1_000_000)
	if res := c.Update(true); res.MonotonicOk || res.RealtimeOk || res.MonotonicRawOk {
		t.Fatalf("imprecise restore pair published parameters: %+v", res)
	}
}

func TestDelegatedUpdateRejectsShortCalibration(t *testing.T) {
	const freq = 3_000_000_000
	for _, parked := range []bool{false, true} {
		fake := &fakePrimedRefClocks{}
		p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, true), 0)
		fake.advance(15*stdtime.Millisecond, freq)
		seed := p.Update(true)
		if !seed.MonotonicOk || !seed.RealtimeOk || seed.MonotonicRawOk {
			t.Fatalf("unexpected boot seed: %+v", seed)
		}
		fake.advance(20*stdtime.Microsecond, freq)
		short := p.Update(parked)
		if !short.MonotonicOk || !short.RealtimeOk || short.MonotonicRawOk {
			t.Fatalf("20 us update (parked=%t) changed readiness: %+v", parked, short)
		}
		if snap, ok := p.TSCSnapshot(); ok {
			t.Fatalf("20 us update (parked=%t) produced a snapshot: %+v", parked, snap)
		}
		fake.advance(ApproxUpdateInterval-20*stdtime.Microsecond, freq)
		res := p.Update(false)
		if snap, ok := p.TSCSnapshot(); !ok || snap.Frequency != freq || !res.MonotonicRawOk || res.MonotonicRaw.Frequency != freq {
			t.Fatalf("full interval failed to calibrate (parked=%t): %+v, %+v", parked, res, snap)
		}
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
			if snap, ok := p.TSCSnapshot(); ok || res2.MonotonicRawOk {
				t.Fatalf("short resume calibrated raw or the snapshot: %+v, %+v", res2, snap)
			}
			fake.advance(ApproxUpdateInterval-tc.resumeAfter, trueFreq)
			res3 := p.Update(false)
			if _, ok := p.TSCSnapshot(); !ok || !res3.MonotonicRawOk {
				t.Fatalf("first full interval failed to calibrate: %+v", res3)
			}
		})
	}
}

func TestResumeDuringBootCorrection(t *testing.T) {
	const freq = 3_000_000_000
	for _, delay := range []stdtime.Duration{10 * stdtime.Millisecond, 2 * ApproxUpdateInterval} {
		t.Run(delay.String(), func(t *testing.T) {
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

				fake.advance(10*stdtime.Millisecond, freq)
				lastRead, ok := res.Monotonic.ComputeTime(fake.Cycles())
				if !ok {
					t.Fatal("monotonic read overflowed before refinement")
				}
				fake.advance(stdtime.Millisecond, freq)
				projected, ok := res.Monotonic.ComputeTime(fake.Cycles())
				res = p.Update(true)
				if !ok || !res.MonotonicOk || int64(res.Monotonic.BaseRef) != projected || projected < lastRead {
					t.Fatalf("refinement with seed %d Hz: got %+v, want continuous time %d", seed, res.Monotonic, projected)
				}

				fake.advance(delay, freq)
				lastRead, ok = res.Monotonic.ComputeTime(fake.Cycles())
				if !ok {
					t.Fatal("monotonic read overflowed before pause")
				}
				p.Park()
				fake.advance(stdtime.Millisecond, freq)
				res = p.Update(true)
				want := max(lastRead, int64(fake.monoNS))
				if got, err := p.GetTime(Monotonic); err != nil || got != want {
					t.Fatalf("resume with seed %d Hz: monotonic = (%d, %v), want (%d, nil)", seed, got, err, want)
				}
				if res.MonotonicOk != (int64(fake.monoNS) >= lastRead) {
					t.Fatalf("resume with seed %d Hz: last read %d, reference %d, got %+v", seed, lastRead, fake.monoNS, res)
				}
				if res.MonotonicOk && (int64(res.Monotonic.BaseRef) != want || res.Monotonic.Frequency != freq) {
					t.Fatalf("resume with seed %d Hz: got %+v, want %d ns at %d Hz", seed, res.Monotonic, want, freq)
				}
				fake.advance(ApproxUpdateInterval, freq)
				if res := p.Update(false); !res.MonotonicOk || res.Monotonic.BaseRef != fake.monoNS || res.Monotonic.Frequency != freq {
					t.Fatalf("after catch-up with seed %d Hz: got %+v, want %d ns at %d Hz", seed, res, fake.monoNS, freq)
				}
			}
		})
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
			p.Park()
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

func TestPrimeClockParkDuringCorrection(t *testing.T) {
	const freq = 3_000_000_000
	for _, parked := range []bool{false, true} {
		fake := &fakePrimedRefClocks{}
		p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
		fake.advance(15*stdtime.Millisecond, freq-freq/500)
		if res := p.Update(true); !res.MonotonicOk {
			t.Fatal("boot sample did not prime monotonic")
		}
		fake.advance(ApproxUpdateInterval, freq)
		refined := p.Update(parked)
		last, ok := refined.Monotonic.ComputeTime(fake.Cycles())
		if !refined.MonotonicOk || !ok || last <= int64(fake.monoNS) {
			t.Fatalf("first refinement (parked=%t) did not preserve the boot lead: %+v", parked, refined)
		}
		fake.advance(500*stdtime.Microsecond, freq)
		resumed := p.Update(true)
		now, ok := resumed.Monotonic.ComputeTime(fake.Cycles())
		if !resumed.MonotonicOk || !ok || now < last {
			t.Fatalf("park during correction (first parked=%t): vDSO time %d after %d, params %+v", parked, now, last, resumed)
		}
	}
}

func TestShortParkRecalibratesPrimedClocks(t *testing.T) {
	const freq = 3_000_000_000
	const bootFreq = freq - freq/500
	for _, tc := range []struct {
		name      string
		knownFreq uint64
	}{
		{name: "measured"},
		{name: "known", knownFreq: bootFreq},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePrimedRefClocks{}
			p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, true), tc.knownFreq)
			fake.advance(15*stdtime.Millisecond, bootFreq)
			seed := p.Update(true)
			if !seed.MonotonicOk || seed.MonotonicRawOk != (tc.knownFreq != 0) {
				t.Fatalf("unexpected boot seed: %+v", seed)
			}
			p.Park()
			fake.advance(20*stdtime.Millisecond, freq)
			res := p.Update(true)
			if !res.MonotonicOk || res.Monotonic.BaseRef != fake.monoNS || res.Monotonic.Frequency != freq {
				t.Errorf("monotonic after short park = %+v, want %d ns at %d Hz", res, fake.monoNS, freq)
			}
			if !res.RealtimeOk || res.Realtime.BaseRef != fake.realNS {
				t.Errorf("realtime after short park = %+v, want %d ns", res.Realtime, fake.realNS)
			}
			if res.MonotonicRawOk != seed.MonotonicRawOk || res.MonotonicRawOk && res.MonotonicRaw.Frequency != freq {
				t.Errorf("raw after short park = %+v, want ready=%v at %d Hz", res, seed.MonotonicRawOk, freq)
			}
			if snap, ok := p.TSCSnapshot(); ok {
				t.Errorf("short park produced a snapshot: %+v", snap)
			}
			fake.advance(ApproxUpdateInterval-20*stdtime.Millisecond, freq)
			p.Update(false)
			if snap, ok := p.TSCSnapshot(); !ok || snap.Frequency != freq {
				t.Errorf("snapshot at first full interval = (%+v, %v), want %d Hz", snap, ok, freq)
			}
		})
	}
}

func TestParkEndsBootCorrection(t *testing.T) {
	const freq = 3_000_000_000
	for _, tc := range []struct {
		name     string
		bootFreq uint64
		waitSecs int
		fail     *ClockID
	}{
		{name: "boot_err_25m", bootFreq: freq + freq/500, waitSecs: 1500},
		{name: "boot_err_1h_recalibrate", bootFreq: freq + freq/10_000, waitSecs: 3600},
		{name: "boot_err_1h_fallback", bootFreq: freq + freq/10_000, waitSecs: 3600, fail: new(Monotonic)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePrimedRefClocks{}
			p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
			fake.advance(15*stdtime.Millisecond, tc.bootFreq)
			if res := p.Update(true); !res.MonotonicOk {
				t.Fatal("boot sample did not prime monotonic")
			}
			fake.advance(ApproxUpdateInterval, freq)
			refined := p.Update(false)
			if !refined.MonotonicOk || refined.Monotonic.Frequency >= freq {
				t.Fatalf("first refinement did not stay ready: %+v", refined)
			}
			wantSnapshot := TSCSnapshot{Cycle: uint64(fake.Cycles()), RealtimeNsec: uint64(fake.realNS), Frequency: freq}
			fake.advance(ApproxUpdateInterval, freq)
			p.Park()
			for range tc.waitSecs {
				fake.advance(stdtime.Second, freq)
			}
			p.Park()
			if saved, err := p.GetTime(Realtime); err != nil || saved != int64(fake.realNS) {
				t.Errorf("realtime at save after %d s parked = (%d, %v), want %d", tc.waitSecs, saved, err, fake.realNS)
			}
			if snap, ok := p.TSCSnapshot(); !ok || snap != wantSnapshot {
				t.Errorf("parked snapshot = (%+v, %v), want (%+v, true)", snap, ok, wantSnapshot)
			}
			fake.fail = tc.fail
			res := p.Update(true)
			fake.fail = nil
			if res.MonotonicOk != (tc.fail == nil) {
				t.Fatalf("unexpected readiness on wake: %+v", res)
			}
			if res.MonotonicOk && (res.Monotonic.BaseRef != fake.monoNS || res.Monotonic.Frequency != freq) {
				t.Errorf("vDSO after park = %+v, want %d ns at %d Hz", res.Monotonic, fake.monoNS, freq)
			}
			first, err := p.GetTime(Monotonic)
			if err != nil || first != int64(fake.monoNS) {
				t.Fatalf("first monotonic read after park = (%d, %v), want %d", first, err, fake.monoNS)
			}
			fake.advance(100*stdtime.Millisecond, freq)
			second, err := p.GetTime(Monotonic)
			if err != nil || second != first+(100*stdtime.Millisecond).Nanoseconds() {
				t.Fatalf("second monotonic read after park = (%d, %v), want %d", second, err, first+(100*stdtime.Millisecond).Nanoseconds())
			}
		})
	}
}

func TestParkKeepsLastVDSORead(t *testing.T) {
	const freq = 24_000_000
	fake := &fakePrimedRefClocks{}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, true), freq-freq/500)
	seed := p.Update(true)
	fake.advance(ApproxUpdateInterval, freq)
	last, ok := seed.Monotonic.ComputeTime(fake.Cycles())
	if !ok || !seed.MonotonicRawOk || last <= int64(fake.monoNS) {
		t.Fatalf("expected a provisional lead over the reference, got %+v", seed)
	}
	p.Park()
	fake.advance(stdtime.Microsecond, freq)
	p.Update(true)
	for _, id := range []ClockID{Monotonic, MonotonicRaw} {
		if got, err := p.GetTime(id); err != nil || got < last {
			t.Errorf("%v after park = (%d, %v), below last vDSO read %d", id, got, err, last)
		}
	}
}

func TestPrimeClockLongParkPreservesMonotonicFloor(t *testing.T) {
	const freq = 3_000_000_000
	fake := &fakePrimedRefClocks{}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
	fake.advance(15*stdtime.Millisecond, freq-freq/500)
	seed := p.Update(true)
	if !seed.MonotonicOk {
		t.Fatal("boot sample did not prime monotonic")
	}
	for range 1500 {
		fake.advance(stdtime.Second, freq)
	}
	saved, ok := seed.Monotonic.ComputeTime(fake.Cycles())
	if !ok || saved-int64(fake.monoNS) < 3*stdtime.Second.Nanoseconds() {
		t.Fatalf("expected a lead of at least 3 s, got %d ns", saved-int64(fake.monoNS))
	}
	if res := p.Update(true); res.MonotonicOk {
		t.Fatalf("extreme boot error did not reset the clock: %+v", res)
	}
	last, err := p.GetTime(Monotonic)
	if err != nil || last < saved {
		t.Fatalf("fallback time (%d, %v) after %d", last, err, saved)
	}
	for tick := 1; tick <= 4; tick++ {
		fake.advance(ApproxUpdateInterval, freq)
		res := p.Update(false)
		if res.MonotonicOk {
			now, ok := res.Monotonic.ComputeTime(fake.Cycles())
			if !ok || now < last {
				t.Fatalf("tick %d: vDSO time %d after %d", tick, now, last)
			}
			last = now
		} else if tick == 4 {
			t.Fatal("monotonic clock did not recover when the reference caught up")
		}
		now, err := p.GetTime(Monotonic)
		if err != nil || now < last {
			t.Fatalf("tick %d: GetTime = (%d, %v) after %d", tick, now, err, last)
		}
		last = now
	}
}

func TestCalibratedClockFloorPreservedWithoutReadyReadWrite(t *testing.T) {
	const freq = 3_000_000_000
	fake := &fakePrimedRefClocks{}
	c := newFakeCalibratedClocks(fake, false).monotonic
	c.Update(false)
	fake.advance(ApproxUpdateInterval, freq-freq/500)
	params, ok := c.Update(false)
	if !ok {
		t.Fatal("initial calibration did not become ready")
	}

	fake.advance(ApproxUpdateInterval, freq)
	gotReady, err := c.GetTime()
	if err != nil {
		t.Fatalf("GetTime on ready clock: %v", err)
	}
	if gotReady <= int64(fake.monoNS) {
		t.Fatalf("expected calibrated clock lead over reference, got %d <= %d", gotReady, fake.monoNS)
	}
	c.mu.RLock()
	floorBeforeReset := c.monotonicFloor
	c.mu.RUnlock()
	if floorBeforeReset != int64(params.BaseRef) {
		t.Fatalf("steady GetTime mutated monotonicFloor to %d, want published base %d", floorBeforeReset, params.BaseRef)
	}

	c.reset("synthetic reset")
	gotFallback, err := c.GetTime()
	if err != nil || gotFallback < gotReady {
		t.Fatalf("fallback GetTime = (%d, %v), want >= %d", gotFallback, err, gotReady)
	}

	fake.advance(500*stdtime.Microsecond, freq)
	if _, ready := c.Update(false); ready {
		t.Fatal("first sample after reset published parameters")
	}
	fake.advance(ApproxUpdateInterval, freq)
	if params, ready := c.Update(false); !ready {
		t.Fatal("calibration after reference passed floor stayed unready")
	} else if int64(params.BaseRef) < gotFallback {
		t.Fatalf("republished BaseRef = %d, want >= %d", params.BaseRef, gotFallback)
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
	const freq = 3_000_000_000
	const realOffset = 1_700_000_000_000_000_000
	fake := &fakePrimedRefClocks{realNS: realOffset}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, true), 0)
	var elapsed stdtime.Duration
	for _, stage := range []struct {
		name     string
		advance  stdtime.Duration
		ready    bool
		snapshot bool
	}{
		{name: "unready", advance: stdtime.Millisecond},
		{name: "provisional", advance: 15 * stdtime.Millisecond, ready: true},
		{name: "calibrated", advance: ApproxUpdateInterval, ready: true, snapshot: true},
	} {
		fake.advance(stage.advance, freq)
		elapsed += stage.advance
		var started, readers sync.WaitGroup
		sampled := make(chan struct{})
		fake.onRawSample = func() {
			close(sampled)
			readers.Wait()
		}
		started.Add(4)
		for range 4 {
			readers.Go(func() {
				started.Done()
				if snap, ok := p.TSCSnapshot(); ok && (!stage.snapshot || snap.Frequency != freq) {
					t.Errorf("%s: premature or invalid snapshot during update: %+v", stage.name, snap)
				}
				<-sampled
				if got, err := p.GetTime(Monotonic); err != nil || got != elapsed.Nanoseconds() {
					t.Errorf("%s: monotonic = (%d, %v), want %v", stage.name, got, err, elapsed)
				}
				wantReal := realOffset + elapsed.Nanoseconds()
				if got, err := p.GetTime(Realtime); err != nil || got != wantReal {
					t.Errorf("%s: realtime = (%d, %v), want %d", stage.name, got, err, wantReal)
				}
				snap, ok := p.TSCSnapshot()
				if ok != stage.snapshot || ok && (snap.Frequency != freq || snap.RealtimeNsec != uint64(wantReal) || snap.Cycle != uint64(fake.Cycles())) {
					t.Errorf("%s: snapshot = (%+v, %v), want valid=%v at %d Hz", stage.name, snap, ok, stage.snapshot, freq)
				}
			})
		}
		started.Wait()
		res := p.Update(!stage.ready)
		select {
		case <-sampled:
		default:
			close(sampled)
			readers.Wait()
			t.Fatalf("%s: update did not reach raw sampling", stage.name)
		}
		if res.MonotonicOk != stage.ready || res.RealtimeOk != stage.ready {
			t.Fatalf("%s: unexpected update readiness: %+v", stage.name, res)
		}
	}
}
