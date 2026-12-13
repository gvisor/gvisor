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

	// maxBootSampleAge caps the monotonic span used to seed the frequency
	// after long delays such as image pulls.
	maxBootSampleAge = 10 * stdtime.Second

	// maxBootRelSpreadDiv caps the allowed relative spread (maxHz-minHz)/minHz
	// for boot-time frequency seeding at 0.5% (at most ~5 ms drift over the
	// first 1 s interval, well inside MaxClockError = 250 ms).
	maxBootRelSpreadDiv = 200

	// Split the allowed uncertainty at the shortest boot interval equally
	// between the two CLOCK_BOOTTIME brackets.
	maxBootSkew = ReferenceNS(minBootSampleInterval / maxBootRelSpreadDiv)
)

type bootClockSample struct {
	samp       sample
	bootBefore ReferenceNS
	bootAfter  ReferenceNS
	valid      bool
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
		c := inner.monotonic
		c.mu.Lock()
		samp, err := captureBootSample(c)
		c.mu.Unlock()
		if err != nil {
			return p
		}
		p.bootMu.Lock()
		p.bootMonotonic = samp
		p.bootMu.Unlock()
	}
	return p
}

// captureBootSample bounds the delay between the monotonic sample and
// either boottime read, including retries in lowOverheadSample. If only
// the bracket fails, the monotonic sample can still anchor calibration.
//
// +checklocks:c.mu
func captureBootSample(c *CalibratedClock) (bootClockSample, error) {
	var b bootClockSample
	for range maxSampleLoops {
		before, beforeErr := c.ref.clocks.clockGettime(Boottime)
		samp, err := c.ref.lowOverheadSample()
		if err != nil {
			return bootClockSample{}, err
		}
		b.samp = samp
		if beforeErr != nil {
			break
		}
		after, err := c.ref.clocks.clockGettime(Boottime)
		if err != nil {
			break
		}
		if after >= before && after-before <= maxBootSkew/2 {
			b.bootBefore, b.bootAfter, b.valid = before, after, true
			break
		}
	}
	return b, nil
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

// Park retires the inner clocks' projections until the next Update.
func (p *PrimedCalibratedClocks) Park() {
	p.inner.Park()
}

// Update implements Clocks.Update.
func (p *PrimedCalibratedClocks) Update(parked bool) UpdateResult {
	pending, boot := p.peekPriming()
	if !pending {
		return p.inner.Update(parked)
	}

	if p.knownFreq > 0 {
		first, _ := p.takeFirstPriming()
		if !first {
			return p.inner.Update(parked)
		}
		var res UpdateResult
		res.Monotonic, res.MonotonicOk = p.updateClockWithSeed(p.inner.monotonic, parked)
		res.Realtime, res.RealtimeOk = p.updateClockWithSeed(p.inner.realtime, parked)
		if p.inner.monotonicRaw != nil {
			res.MonotonicRaw, res.MonotonicRawOk = p.updateClockWithSeed(p.inner.monotonicRaw, parked)
		}
		return res
	}

	return p.updateWithBootSample(parked, boot)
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
	latest, err := captureBootSample(c)
	if err != nil {
		c.mu.Unlock()
		p.takeFirstPriming()
		return p.updateNonMonotonic(parked, 0)
	}
	// If this early Update ran before minBootSampleInterval elapsed since boot
	// creation, retain a single sample so normal 1s recovery remains intact,
	// keep primingPending armed for a follow-up Prime call at kernel start,
	// and do not publish unvalidated parameters.
	newest := latest.samp
	elapsed := newest.ref - boot.samp.ref
	if elapsed >= 0 && elapsed < ReferenceNS(minBootSampleInterval) {
		if len(c.ref.samples) == 0 {
			c.ref.samples = append(c.ref.samples, newest)
		}
		c.mu.Unlock()
		keepSingleSample(p.inner.realtime)
		if p.inner.monotonicRaw != nil {
			keepSingleSample(p.inner.monotonicRaw)
		}
		return UpdateResult{}
	}
	first, claimedBoot := p.takeFirstPriming()
	if !first {
		c.mu.Unlock()
		return p.inner.Update(parked)
	}

	// The outer boottime interval includes any suspend between samples,
	// during which the counter may keep running but monotonic time stops.
	if !latest.valid || (latest.bootAfter-claimedBoot.bootBefore-elapsed).Magnitude() > maxBootSkew {
		// An early update may also have saved pre-suspend anchors.
		c.ref.samples = append(c.ref.samples[:0], newest)
		c.mu.Unlock()
		for _, secondary := range [...]*CalibratedClock{p.inner.realtime, p.inner.monotonicRaw} {
			if secondary != nil {
				secondary.mu.Lock()
				secondary.ref.samples = secondary.ref.samples[:0]
				secondary.mu.Unlock()
			}
		}
		return p.updateNonMonotonic(parked, 0)
	}

	var res UpdateResult
	res.Monotonic, res.MonotonicOk = primeMonotonicFromSample(c, claimedBoot.samp, newest, parked)
	c.mu.Unlock()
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
	res.Realtime, res.RealtimeOk = primeSecondaryClock(p.inner.realtime, seedFreq, parked)
	if p.inner.monotonicRaw != nil {
		// A monotonic-derived frequency may include NTP frequency adjustment
		// that CLOCK_MONOTONIC_RAW must not publish.
		res.MonotonicRaw, res.MonotonicRawOk = primeSecondaryClock(p.inner.monotonicRaw, 0, parked)
	}
	return res
}

// +checklocksexclude:c.mu
func keepSingleSample(c *CalibratedClock) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ready || len(c.ref.samples) != 0 {
		return
	}
	s, err := c.ref.lowOverheadSample()
	if err != nil {
		return
	}
	c.ref.samples = append(c.ref.samples, s)
}

// primeMonotonicFromSample validates newest against boot. If an entire
// ApproxUpdateInterval has already elapsed since an earlier stored sample, it
// delegates to ordinary two-sample calibration so the clock becomes fully
// calibrated (non-provisional). Otherwise, if the interval and relative spread
// stay inside strict bounds, it seeds provisional parameters with a single
// stored sample so TSCSnapshot remains gated until the next regular Update.
//
// +checklocks:c.mu
func primeMonotonicFromSample(c *CalibratedClock, boot sample, newest sample, parked bool) (Parameters, bool) {
	c.ref.samples = append(c.ref.samples, newest)
	if canSeed := c.calibrate(parked); !canSeed {
		return c.params, c.ready
	}
	if newest.before <= boot.after || newest.ref <= boot.ref {
		return Parameters{}, false
	}
	refInterval := uint64(newest.ref - boot.ref)
	if refInterval < uint64(minBootSampleInterval.Nanoseconds()) || refInterval > uint64(maxBootSampleAge.Nanoseconds()) {
		return Parameters{}, false
	}
	return c.seedFromPair(boot, newest, refInterval)
}

// +checklocksexclude:c.mu
func primeSecondaryClock(c *CalibratedClock, seedFreq uint64, parked bool) (Parameters, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ready {
		return c.params, true
	}
	newest, err := c.ref.lowOverheadSample()
	if err != nil {
		return Parameters{}, false
	}
	c.ref.samples = append(c.ref.samples, newest)
	if canSeed := c.calibrate(parked); !canSeed || seedFreq == 0 {
		return c.params, c.ready
	}
	c.publish(Parameters{
		Frequency:  seedFreq,
		BaseRef:    newest.ref,
		BaseCycles: newest.after,
	}, 0)
	return c.params, c.ready
}

// updateClockWithSeed runs the inner update for a clock when a fixed hardware
// counter frequency is known, and if still uncalibrated installs that rate on
// its single sample.
//
// +checklocksexclude:c.mu
func (p *PrimedCalibratedClocks) updateClockWithSeed(c *CalibratedClock, parked bool) (Parameters, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if canSeed := c.updateLocked(parked); !canSeed {
		return c.params, c.ready
	}
	newest := c.ref.samples[0]
	c.publish(Parameters{
		Frequency:  p.knownFreq,
		BaseRef:    newest.ref,
		BaseCycles: newest.after,
	}, 0)
	return c.params, c.ready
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
	return p.inner.TSCSnapshot()
}
