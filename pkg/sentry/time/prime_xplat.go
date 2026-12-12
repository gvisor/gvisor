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
	stdtime "time"
)

const (
	// minBootSampleInterval is the shortest span accepted when seeding an
	// initial frequency on architectures without a fixed counter register.
	minBootSampleInterval = 2 * stdtime.Millisecond

	// maxBootSampleAge caps the elapsed span between sandbox creation and
	// priming accepted for boot-time frequency seeding so long image pulls or
	// host suspends fall back to normal calibration.
	maxBootSampleAge = 10 * stdtime.Second

	// maxBootRelSpreadDiv caps the allowed relative spread (maxHz-minHz)/minHz
	// for boot-time frequency seeding at 0.5% (at most ~5 ms drift over the
	// first 1 s interval, well inside MaxClockError = 250 ms).
	maxBootRelSpreadDiv = 200
)

type bootClockSample struct {
	samp  sample
	valid bool
}

// PrimedCalibratedClocks wraps CalibratedClocks so VDSO timekeeping parameters
// become ready at sandbox startup instead of waiting one full
// ApproxUpdateInterval (1 s) for two samples.
//
// On architectures with a fixed counter frequency (arm64), the first Update
// seeds initial parameters from that frequency immediately. On architectures
// without a fixed counter register (amd64), NewPrimedCalibratedClocks captures
// a startup monotonic reference sample; if the first Update arrives before
// minBootSampleInterval has elapsed (for example during early Timekeeper setup),
// primingPending stays armed without accumulating sub-2ms sample pairs so a
// follow-up Prime update right before guest tasks start can seed validated
// parameters once enough setup time has elapsed. Once the boot span reaches
// minBootSampleInterval (or the inner clocks become calibrated), primingPending
// is retired permanently and all later Update calls delegate to
// CalibratedClocks.Update.
//
// Update callers are serialized by the Timekeeper's updateMu; bootMu keeps the
// one-shot priming handoff safe regardless.
type PrimedCalibratedClocks struct {
	inner     *CalibratedClocks
	knownFreq uint64

	bootMu sync.Mutex
	// +checklocks:bootMu
	primingPending bool
	// +checklocks:bootMu
	bootMonotonic bootClockSample
}

// NewPrimedCalibratedClocks constructs a PrimedCalibratedClocks backed by
// NewCalibratedClocks(monotonicRawEnabled). On architectures without a fixed
// counter register (amd64), it records a startup monotonic reference sample so
// startup priming can seed initial parameters once enough setup time elapses.
func NewPrimedCalibratedClocks(monotonicRawEnabled bool) *PrimedCalibratedClocks {
	return newPrimedCalibratedClocks(NewCalibratedClocks(monotonicRawEnabled), knownCounterFrequency())
}

func newPrimedCalibratedClocks(inner *CalibratedClocks, knownFreq uint64) *PrimedCalibratedClocks {
	p := &PrimedCalibratedClocks{
		inner:          inner,
		knownFreq:      knownFreq,
		primingPending: true,
	}
	if knownFreq == 0 {
		samp := captureBootSample(inner.monotonic)
		p.bootMu.Lock()
		p.bootMonotonic = samp
		p.bootMu.Unlock()
	}
	return p
}

// +checklocksexclude:c.mu
func captureBootSample(c *CalibratedClock) bootClockSample {
	c.mu.Lock()
	samp, err := c.ref.lowOverheadSample()
	c.mu.Unlock()
	if err != nil {
		return bootClockSample{}
	}
	return bootClockSample{samp: samp, valid: true}
}

// PrimingPending reports whether boot-time priming has not yet completed or
// been retired.
func (p *PrimedCalibratedClocks) PrimingPending() bool {
	p.bootMu.Lock()
	defer p.bootMu.Unlock()
	return p.primingPending
}

func (p *PrimedCalibratedClocks) peekPriming() (pending bool, boot bootClockSample) {
	p.bootMu.Lock()
	defer p.bootMu.Unlock()
	return p.primingPending, p.bootMonotonic
}

// takeFirstPriming consumes the one-shot priming token and returns the saved
// boot sample in a single bootMu section, so concurrent Update calls consume
// the token exactly once and exactly one caller sees the boot sample.
func (p *PrimedCalibratedClocks) takeFirstPriming() (first bool, boot bootClockSample) {
	p.bootMu.Lock()
	defer p.bootMu.Unlock()
	if !p.primingPending {
		return false, bootClockSample{}
	}
	p.primingPending = false
	boot = p.bootMonotonic
	p.bootMonotonic = bootClockSample{}
	return true, boot
}

// Update implements Clocks.Update.
func (p *PrimedCalibratedClocks) Update(parked bool) UpdateResult {
	pending, boot := p.peekPriming()
	if !pending {
		return p.updateDelegated(parked)
	}

	if p.knownFreq > 0 {
		first, _ := p.takeFirstPriming()
		if !first {
			return p.updateDelegated(parked)
		}
		var res UpdateResult
		res.Monotonic, res.MonotonicOk = p.updateClockWithSeed(p.inner.monotonic, parked, p.knownFreq)
		res.Realtime, res.RealtimeOk = p.updateClockWithSeed(p.inner.realtime, parked, p.knownFreq)
		if p.inner.monotonicRaw != nil {
			res.MonotonicRaw, res.MonotonicRawOk = p.updateClockWithSeed(p.inner.monotonicRaw, parked, p.knownFreq)
		}
		return res
	}

	return p.updateWithBootSample(parked, boot)
}

// updateDelegated runs ordinary calibration after priming has been retired.
// If monotonic is still provisional (seeded from a single boot sample) and a
// parked update arrives within ApproxUpdateInterval (for example during
// save-resume), it passes parked=false to monotonic so errorAdjust preserves
// VDSO continuity instead of stepping backwards to actual.BaseRef.
func (p *PrimedCalibratedClocks) updateDelegated(parked bool) UpdateResult {
	if !parked || !p.inner.monotonic.provisional() {
		return p.inner.Update(parked)
	}
	var res UpdateResult
	monoParked := !p.withinProvisionalInterval(p.inner.monotonic)
	res.Monotonic, res.MonotonicOk = p.inner.monotonic.Update(monoParked)
	res.Realtime, res.RealtimeOk = p.inner.realtime.Update(parked)
	if p.inner.monotonicRaw != nil {
		res.MonotonicRaw, res.MonotonicRawOk = p.inner.monotonicRaw.Update(parked)
	}
	return res
}

// +checklocksexclude:c.mu
func (p *PrimedCalibratedClocks) withinProvisionalInterval(c *CalibratedClock) bool {
	c.mu.RLock()
	if !c.ready || len(c.ref.samples) >= 2 {
		c.mu.RUnlock()
		return false
	}
	baseCycles := c.params.BaseCycles
	freq := c.params.Frequency
	nowCycles := c.ref.Cycles()
	c.mu.RUnlock()
	if freq == 0 || nowCycles < baseCycles {
		return false
	}
	elapsedNS, ok := muldiv64(uint64(nowCycles-baseCycles), uint64(stdtime.Second.Nanoseconds()), freq)
	return ok && elapsedNS < uint64(ApproxUpdateInterval.Nanoseconds())
}

// updateWithBootSample handles the amd64 startup path where counter frequency
// is measured across the boot interval from boot.samp to a fresh sample.
func (p *PrimedCalibratedClocks) updateWithBootSample(parked bool, boot bootClockSample) UpdateResult {
	if !boot.valid {
		p.takeFirstPriming()
		return p.inner.Update(parked)
	}

	c := p.inner.monotonic
	c.mu.Lock()
	if c.ready {
		c.mu.Unlock()
		p.takeFirstPriming()
		return p.inner.Update(parked)
	}
	newest, err := c.ref.lowOverheadSample()
	if err != nil {
		c.resetLocked("Unable to update calibrated clock: %v.", err)
		c.mu.Unlock()
		p.takeFirstPriming()
		return p.updateNonMonotonic(parked, 0)
	}
	// If this early Update ran before minBootSampleInterval elapsed since boot
	// creation, retain a single sample so normal 1s recovery remains intact,
	// keep primingPending armed for a follow-up Prime call at kernel start,
	// and do not publish unvalidated parameters.
	if newest.ref > boot.samp.ref && uint64(newest.ref-boot.samp.ref) < uint64(minBootSampleInterval.Nanoseconds()) {
		setSingleSample(c, newest)
		c.mu.Unlock()
		keepSingleSample(p.inner.realtime)
		if p.inner.monotonicRaw != nil {
			keepSingleSample(p.inner.monotonicRaw)
		}
		return UpdateResult{}
	}
	c.mu.Unlock()

	first, claimedBoot := p.takeFirstPriming()
	if !first {
		return p.updateDelegated(parked)
	}

	var res UpdateResult
	res.Monotonic, res.MonotonicOk = primeMonotonicFromSample(c, claimedBoot.samp, newest, parked)
	if !res.MonotonicOk {
		// Boot sample rejected (stale >10s, excessive spread, or backward cycles).
		// Still allow non-monotonic clocks to collect their single initial sample.
		nonMono := p.updateNonMonotonic(parked, 0)
		res.Realtime, res.RealtimeOk = nonMono.Realtime, nonMono.RealtimeOk
		res.MonotonicRaw, res.MonotonicRawOk = nonMono.MonotonicRaw, nonMono.MonotonicRawOk
		return res
	}

	seedFreq := res.Monotonic.Frequency
	if !c.provisional() {
		seedFreq = 0
	}
	nonMono := p.updateNonMonotonic(parked, seedFreq)
	res.Realtime, res.RealtimeOk = nonMono.Realtime, nonMono.RealtimeOk
	res.MonotonicRaw, res.MonotonicRawOk = nonMono.MonotonicRaw, nonMono.MonotonicRawOk
	return res
}

// updateNonMonotonic updates realtime (seeding with seedFreq when non-zero and
// uncalibrated) and monotonicRaw (never seeded from a monotonic-derived rate).
func (p *PrimedCalibratedClocks) updateNonMonotonic(parked bool, seedFreq uint64) UpdateResult {
	var res UpdateResult
	if seedFreq > 0 {
		res.Realtime, res.RealtimeOk = primeRealtimeWithSeed(p.inner.realtime, seedFreq)
	} else {
		res.Realtime, res.RealtimeOk = p.inner.realtime.Update(parked)
	}
	if p.inner.monotonicRaw != nil {
		// A monotonic-derived frequency may include NTP frequency adjustment
		// that CLOCK_MONOTONIC_RAW must not publish.
		res.MonotonicRaw, res.MonotonicRawOk = p.inner.monotonicRaw.Update(parked)
	}
	return res
}

// +checklocks:c.mu
func setSingleSample(c *CalibratedClock, s sample) {
	if len(c.ref.samples) == 0 {
		c.ref.samples = append(c.ref.samples, s)
	} else {
		c.ref.samples[0] = s
		c.ref.samples = c.ref.samples[:1]
	}
}

// +checklocksexclude:c.mu
func keepSingleSample(c *CalibratedClock) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ready {
		return
	}
	s, err := c.ref.lowOverheadSample()
	if err != nil {
		return
	}
	setSingleSample(c, s)
}

// primeMonotonicFromSample validates newest against boot. If an entire
// ApproxUpdateInterval has already elapsed since an earlier stored sample, it
// delegates to ordinary two-sample calibration so the clock becomes fully
// calibrated (non-provisional). Otherwise, if the interval and relative spread
// stay inside strict bounds, it seeds provisional parameters with a single
// stored sample so TSCSnapshot remains gated until the next regular Update.
//
// +checklocksexclude:c.mu
func primeMonotonicFromSample(c *CalibratedClock, boot sample, newest sample, parked bool) (Parameters, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ready {
		return c.params, true
	}

	// If a prior early sample already sits at least one full update interval
	// behind newest, calibrate directly as two ordinary samples.
	if len(c.ref.samples) >= 1 && newest.ref > c.ref.samples[0].ref &&
		uint64(newest.ref-c.ref.samples[0].ref) >= uint64(ApproxUpdateInterval.Nanoseconds()) {
		c.ref.samples = append(c.ref.samples, newest)
		if len(c.ref.samples) > maxSamples {
			c.ref.samples = c.ref.samples[1:]
		}
		oldest, latest, ok := c.ref.Range()
		if ok && latest.before > oldest.after && latest.ref > oldest.ref {
			nsPerS := uint64(stdtime.Second.Nanoseconds())
			refInterval := uint64(latest.ref - oldest.ref)
			minHz, okMin := muldiv64(uint64(latest.before-oldest.after), nsPerS, refInterval)
			maxHz, okMax := muldiv64(uint64(latest.after-oldest.before), nsPerS, refInterval)
			if okMin && okMax {
				c.updateParams(Parameters{
					Frequency:  (minHz + maxHz) / 2,
					BaseRef:    latest.ref,
					BaseCycles: latest.after,
				}, parked)
				return c.params, c.ready
			}
		}
	}

	setSingleSample(c, newest)
	if newest.before <= boot.after || newest.ref <= boot.ref {
		return Parameters{}, false
	}
	refInterval := uint64(newest.ref - boot.ref)
	if refInterval < uint64(minBootSampleInterval.Nanoseconds()) || refInterval > uint64(maxBootSampleAge.Nanoseconds()) {
		return Parameters{}, false
	}
	nsPerS := uint64(stdtime.Second.Nanoseconds())
	minCount := uint64(newest.before - boot.after)
	maxCount := uint64(newest.after - boot.before)
	minHz, ok := muldiv64(minCount, nsPerS, refInterval)
	if !ok || minHz == 0 {
		return Parameters{}, false
	}
	maxHz, ok := muldiv64(maxCount, nsPerS, refInterval)
	if !ok || maxHz < minHz || maxHz-minHz > minHz/maxBootRelSpreadDiv {
		return Parameters{}, false
	}
	c.params = Parameters{
		Frequency:  minHz + (maxHz-minHz)/2,
		BaseRef:    newest.ref,
		BaseCycles: newest.after,
	}
	c.errorNS = 0
	c.ready = true
	return c.params, true
}

// primeRealtimeWithSeed collects one fresh realtime sample and installs
// seedFreq on it while keeping len(samples) == 1 (provisional).
//
// +checklocksexclude:c.mu
func primeRealtimeWithSeed(c *CalibratedClock, seedFreq uint64) (Parameters, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ready {
		return c.params, true
	}
	newest, err := c.ref.lowOverheadSample()
	if err != nil {
		c.resetLocked("Unable to update calibrated clock: %v.", err)
		return Parameters{}, false
	}
	setSingleSample(c, newest)
	c.params = Parameters{
		Frequency:  seedFreq,
		BaseRef:    newest.ref,
		BaseCycles: newest.after,
	}
	c.errorNS = 0
	c.ready = true
	return c.params, true
}

// updateClockWithSeed runs the inner update for a clock when a fixed hardware
// counter frequency is known, and if still uncalibrated installs seedFreq on
// its single sample.
//
// +checklocksexclude:c.mu
func (p *PrimedCalibratedClocks) updateClockWithSeed(c *CalibratedClock, parked bool, seedFreq uint64) (Parameters, bool) {
	params, ok := c.Update(parked)
	if ok {
		return params, true
	}
	if seedFreq == 0 {
		return Parameters{}, false
	}
	return primeFirstSampleWithKnownFreq(c, seedFreq)
}

// primeFirstSampleWithKnownFreq seeds c from its single newest sample and a
// known hardware counter frequency (CNTFRQ_EL0 on arm64).
//
// +checklocksexclude:c.mu
func primeFirstSampleWithKnownFreq(c *CalibratedClock, freq uint64) (Parameters, bool) {
	if freq == 0 {
		return Parameters{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ready {
		return c.params, true
	}
	if len(c.ref.samples) != 1 {
		return Parameters{}, false
	}
	newest := c.ref.samples[0]
	c.params = Parameters{
		Frequency:  freq,
		BaseRef:    newest.ref,
		BaseCycles: newest.after,
	}
	c.errorNS = 0
	c.ready = true
	return c.params, true
}

// GetTime implements Clocks.GetTime.
func (p *PrimedCalibratedClocks) GetTime(c ClockID) (int64, error) {
	return p.inner.GetTime(c)
}

// MonotonicRawEnabled implements Clocks.MonotonicRawEnabled.
func (p *PrimedCalibratedClocks) MonotonicRawEnabled() bool {
	return p.inner.MonotonicRawEnabled()
}

// TSCSnapshot implements Clocks.TSCSnapshot. It reports the inner snapshot
// only once realtime has been calibrated by two ordinary samples; a boot-seeded
// realtime frequency is a bounded estimate and must not be saved as checkpoint
// metadata, where restore multiplies the entire elapsed wall time by it.
func (p *PrimedCalibratedClocks) TSCSnapshot() (TSCSnapshot, bool) {
	if p.inner.realtime.provisional() {
		return TSCSnapshot{}, false
	}
	return p.inner.TSCSnapshot()
}
