// Copyright 2018 The gVisor Authors.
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

// Package time provides a calibrated clock synchronized to a system reference
// clock.
package time

import (
	"time"

	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/metric"
	"gvisor.dev/gvisor/pkg/sync"
)

// CalibratedClock implements a clock that tracks a reference clock.
//
// Users should call Update at regular intervals of around approxUpdateInterval
// to ensure that the clock does not drift significantly from the reference
// clock.
type CalibratedClock struct {
	// mu protects ref's mutable sampling state.
	// TODO(mpratt): consider a sequence counter for read locking.
	mu sync.RWMutex

	// ref samples the reference clock that this clock is calibrated against.
	// The pointer is immutable; its samples and overhead are protected by mu.
	// The sampler has no link back to this clock, so checklocks cannot name
	// the owning mutex for the sampler's fields and methods.
	ref *sampler

	// +checklocks:mu
	monotonicFloor int64

	// ready indicates that the fields below are ready for use calculating
	// time.
	//
	// +checklocks:mu
	ready bool

	// A short interval can seed provisional parameters from an ordinary
	// first sample or a sample retained from a ready clock at Park.
	// An unvalidated boot retry is not a suitable anchor.
	//
	// +checklocks:mu
	allowShortCalibration bool

	// params are the current timekeeping parameters.
	//
	// +checklocks:mu
	params Parameters

	// measuredFrequency belongs to the retained samples, not the temporary
	// correction in params. It remains valid for TSCSnapshot while parked.
	//
	// +checklocks:mu
	measuredFrequency uint64

	// errorNS is the estimated clock error in nanoseconds.
	//
	// +checklocks:mu
	errorNS ReferenceNS
}

// NewCalibratedClock creates a CalibratedClock that tracks the given ClockID.
func NewCalibratedClock(c ClockID) *CalibratedClock {
	return &CalibratedClock{
		ref: newSampler(c),
	}
}

// Debugf logs at debug level.
func (c *CalibratedClock) Debugf(format string, v ...any) {
	if log.IsLogging(log.Debug) {
		args := []any{c.ref.clockID}
		args = append(args, v...)
		log.Debugf("CalibratedClock(%v): "+format, args...)
	}
}

// Infof logs at info level.
func (c *CalibratedClock) Infof(format string, v ...any) {
	if log.IsLogging(log.Info) {
		args := []any{c.ref.clockID}
		args = append(args, v...)
		log.Infof("CalibratedClock(%v): "+format, args...)
	}
}

// Warningf logs at warning level.
func (c *CalibratedClock) Warningf(format string, v ...any) {
	if log.IsLogging(log.Warning) {
		args := []any{c.ref.clockID}
		args = append(args, v...)
		log.Warningf("CalibratedClock(%v): "+format, args...)
	}
}

// reset forces the clock to restart the calibration process, logging the
// passed message.
//
// +checklocksexclude:c.mu
func (c *CalibratedClock) reset(str string, v ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.resetLocked(str, v...)
}

// resetLocked is equivalent to reset with c.mu already held for writing.
//
// +checklocks:c.mu
func (c *CalibratedClock) resetLocked(str string, v ...any) {
	c.Warningf(str+" Resetting clock.", v...)
	c.retireParams()
	c.ref.Reset()
	c.measuredFrequency = 0
	c.allowShortCalibration = false
	metric.WeirdnessMetric.Increment(&metric.WeirdnessTypeTimeFallback)
}

// +checklocks:c.mu
func (c *CalibratedClock) retireParams() {
	if c.ready && c.ref.clockID != Realtime {
		if now, ok := c.params.ComputeTime(c.ref.Cycles()); ok && now > c.monotonicFloor {
			c.monotonicFloor = now
		}
	}
	c.params = Parameters{}
	c.ready = false
}

// +checklocks:c.mu
func (c *CalibratedClock) publish(params Parameters, errorNS ReferenceNS) {
	if c.ref.clockID != Realtime {
		if int64(params.BaseRef) < c.monotonicFloor {
			if c.ready {
				c.resetLocked("Clock would go backwards.")
			}
			return
		}
		c.monotonicFloor = int64(params.BaseRef)
	}
	c.params = params
	c.errorNS = errorNS
	if !c.ready {
		c.ready = true
		c.Infof("ready")
	}
}

// updateParams updates the timekeeping parameters based on the passed
// parameters.
//
// actual is the actual estimated timekeeping parameters. The stored parameters
// may need to be adjusted slightly from these values to compensate for error.
//
// +checklocks:c.mu
func (c *CalibratedClock) updateParams(actual Parameters, parked bool) {
	c.measuredFrequency = actual.Frequency
	if !c.ready || (parked && c.ref.clockID == Realtime) {
		c.publish(actual, 0)
		return
	}

	// Otherwise, adjust the params to correct for errors.
	newParams, errorNS, err := errorAdjust(c.params, actual, actual.BaseCycles)
	if err != nil {
		// Something is very wrong. Reset and try again from the
		// beginning.
		c.resetLocked("Unable to update params: %v.", err)
		return
	}

	if errorNS.Magnitude() >= MaxClockError {
		// We should never get such extreme error, something is very
		// wrong. Reset everything and start again.
		//
		// TODO(mpratt): We could allow Realtime clock jumps here.
		log.Warningf("Clock(%v): error: %v ns, adjusted frequency from %v Hz to %v Hz", c.ref.clockID, errorNS, c.params.Frequency, newParams.Frequency)
		c.resetLocked("Extreme clock error.")
		return
	}

	c.publish(newParams, errorNS)
}

// Update runs the update step of the clock, updating its synchronization with
// the reference clock.
//
// Update returns timekeeping and true with the new timekeeping parameters if
// the clock is calibrated. Update should be called regularly to prevent the
// clock from getting significantly out of sync from the reference clock.
//
// parked indicates that this Update resumes a parked (unobserved) period; see
// updateParams.
//
// The returned timekeeping parameters are invalidated on the next call to
// Update.
//
// +checklocksexclude:c.mu
func (c *CalibratedClock) Update(parked bool) (Parameters, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.ref.samples) == 0 {
		c.allowShortCalibration = true
	}
	c.updateLocked(parked)
	return c.params, c.ready
}

// +checklocks:c.mu
func (c *CalibratedClock) updateLocked(parked bool) (canSeed bool) {
	if err := c.ref.Sample(); err != nil {
		c.resetLocked("Unable to update calibrated clock: %v.", err)
		return false
	}

	return c.calibrate(parked)
}

// +checklocks:c.mu
func (c *CalibratedClock) calibrate(parked bool) (canSeed bool) {
	oldest, newest, ok := c.ref.Range()
	if !ok {
		return !c.ready
	}
	elapsed := newest.ref - oldest.ref
	monoElapsed := elapsed
	if c.ref.clockID == Realtime || c.ref.clockID == MonotonicRaw {
		monoElapsed = newest.mono - oldest.mono
	}
	if c.ref.clockID == Realtime {
		if elapsed < 0 || monoElapsed < 0 || (elapsed-monoElapsed).Magnitude() > ReferenceNS(time.Millisecond) {
			c.resetLocked("Realtime clock stepped during calibration.")
			c.ref.samples = append(c.ref.samples, newest)
			return false
		}
		elapsed = monoElapsed
	}
	if elapsed < 0 || monoElapsed < 0 || newest.before < oldest.after {
		c.resetLocked("Reference clock or counter went backwards.")
		return false
	}
	if elapsed > 0 && newest.before == oldest.after {
		c.resetLocked("Counter did not advance.")
		return false
	}
	// The updater runs on CLOCK_MONOTONIC even when measuring the raw rate.
	if monoElapsed < ReferenceNS(ApproxUpdateInterval) {
		c.ref.samples = c.ref.samples[:len(c.ref.samples)-1]
		if !c.ready {
			if c.allowShortCalibration && elapsed > 0 {
				c.seedFromPair(oldest, newest, uint64(elapsed))
			}
			return !c.ready
		}
		if parked && c.ref.clockID == Realtime {
			c.publish(Parameters{
				BaseCycles: newest.after,
				BaseRef:    newest.ref,
				Frequency:  c.params.Frequency,
			}, 0)
		} else {
			now, ok := c.params.ComputeTime(newest.after)
			if !ok {
				c.resetLocked("Unable to project the current calibration.")
				return false
			}
			c.publish(Parameters{
				BaseCycles: newest.after,
				BaseRef:    ReferenceNS(now),
				Frequency:  c.params.Frequency,
			}, c.errorNS)
		}
		return false
	}

	minCount := uint64(newest.before - oldest.after)
	maxCount := uint64(newest.after - oldest.before)
	refInterval := uint64(elapsed)

	// freq hz = count / (interval ns) * (nsPerS ns) / (1 s)
	nsPerS := uint64(time.Second.Nanoseconds())

	minHz, ok := muldiv64(minCount, nsPerS, refInterval)
	if !ok {
		c.resetLocked("Unable to update calibrated clock: (%v - %v) * %v / %v overflows.", newest.before, oldest.after, nsPerS, refInterval)
		return false
	}

	maxHz, ok := muldiv64(maxCount, nsPerS, refInterval)
	if !ok {
		c.resetLocked("Unable to update calibrated clock: (%v - %v) * %v / %v overflows.", newest.after, oldest.before, nsPerS, refInterval)
		return false
	}

	if minHz == 0 || maxHz < minHz {
		c.resetLocked("Invalid frequency range: %d to %d Hz.", minHz, maxHz)
		return false
	}

	c.updateParams(Parameters{
		Frequency:  minHz + (maxHz-minHz)/2,
		BaseRef:    newest.ref,
		BaseCycles: newest.after,
	}, parked)

	return false
}

// +checklocks:c.mu
func (c *CalibratedClock) seedFromPair(oldest, newest sample, refInterval uint64) (Parameters, bool) {
	nsPerS := uint64(time.Second.Nanoseconds())
	minCount := uint64(newest.before - oldest.after)
	maxCount := uint64(newest.after - oldest.before)
	minHz, ok := muldiv64(minCount, nsPerS, refInterval)
	if !ok || minHz == 0 {
		return Parameters{}, false
	}
	maxHz, ok := muldiv64(maxCount, nsPerS, refInterval)
	if !ok || maxHz < minHz || maxHz-minHz > minHz/maxBootRelSpreadDiv {
		return Parameters{}, false
	}
	c.publish(Parameters{
		Frequency:  minHz + (maxHz-minHz)/2,
		BaseRef:    newest.ref,
		BaseCycles: newest.after,
	}, 0)
	return c.params, c.ready
}

// +checklocksread:c.mu
func (c *CalibratedClock) referenceTime() (int64, error) {
	now, err := c.ref.Syscall()
	if err != nil {
		return 0, err
	}
	if c.ref.clockID != Realtime && int64(now) < c.monotonicFloor {
		return c.monotonicFloor, nil
	}
	return int64(now), nil
}

// GetTime returns the current time based on the clock calibration.
//
// +checklocksexclude:c.mu
func (c *CalibratedClock) GetTime() (int64, error) {
	c.mu.RLock()

	if !c.ready {
		// Fallback to a syscall.
		now, err := c.referenceTime()
		c.mu.RUnlock()
		return now, err
	}

	now := c.ref.Cycles()
	v, ok := c.params.ComputeTime(now)
	if !ok {
		// The calibrated computation overflowed. Fall back to the reference
		// clock.
		params := c.params
		c.mu.RUnlock()
		c.mu.Lock()
		// Reset only if the overflowing calibration is still current.
		if c.ready && c.params == params {
			c.resetLocked("Time computation overflowed. params = %+v, now = %v.", params, now)
		}
		now, err := c.referenceTime()
		c.mu.Unlock()
		return now, err
	}

	c.mu.RUnlock()
	return v, nil
}

// Params returns the current timekeeping parameters, and whether the clock is
// calibrated. The parameters are in whatever cycle domain c.ref samples, which
// for the real TSC clock includes any guest TSC offset.
func (c *CalibratedClock) Params() (Parameters, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.params, c.ready
}

// provisional reports whether c is ready only because its parameters were
// seeded from a single sample (e.g. a boot-time frequency estimate) rather
// than calibrated from two samples by Update.
//
// +checklocksexclude:c.mu
func (c *CalibratedClock) provisional() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.ready {
		return false
	}
	return len(c.ref.samples) < 2
}

// CalibratedClocks contains calibrated monotonic and realtime clocks.
//
// TODO(mpratt): We know that Linux runs the monotonic and realtime clocks at
// the same rate, so rather than tracking both individually, we could do one
// calibration for both clocks.
type CalibratedClocks struct {
	// monotonic is the clock tracking the system monotonic clock.
	monotonic *CalibratedClock

	// realtime is the realtime equivalent of monotonic.
	realtime *CalibratedClock

	// monotonicRaw tracks the host CLOCK_MONOTONIC_RAW clock. It is nil unless
	// enabled via NewCalibratedClocks.
	monotonicRaw *CalibratedClock
}

// NewCalibratedClocks creates a CalibratedClocks. If monotonicRawEnabled is
// true, host CLOCK_MONOTONIC_RAW is additionally tracked as a distinct clock
// (addressable as MonotonicRaw).
func NewCalibratedClocks(monotonicRawEnabled bool) *CalibratedClocks {
	c := &CalibratedClocks{
		monotonic: NewCalibratedClock(Monotonic),
		realtime:  NewCalibratedClock(Realtime),
	}
	if monotonicRawEnabled {
		c.monotonicRaw = NewCalibratedClock(MonotonicRaw)
	}
	return c
}

// Park bounds the last possible vDSO read before the updater stops.
// Keep the samples for recalibration, but do not extrapolate a temporary
// correction through an unbounded period without updates.
//
// +checklocksexclude:c.monotonic.mu
// +checklocksexclude:c.realtime.mu
// +checklocksexclude:c.monotonicRaw.mu
func (c *CalibratedClocks) Park() {
	for _, clock := range [...]*CalibratedClock{c.monotonic, c.realtime, c.monotonicRaw} {
		if clock != nil {
			clock.mu.Lock()
			clock.allowShortCalibration = clock.allowShortCalibration || clock.ready
			clock.retireParams()
			clock.mu.Unlock()
		}
	}
}

// Update implements Clocks.Update.
//
// +checklocksexclude:c.monotonic.mu
// +checklocksexclude:c.realtime.mu
// +checklocksexclude:c.monotonicRaw.mu
func (c *CalibratedClocks) Update(parked bool) UpdateResult {
	var res UpdateResult
	res.Monotonic, res.MonotonicOk = c.monotonic.Update(parked)
	res.Realtime, res.RealtimeOk = c.realtime.Update(parked)
	if c.monotonicRaw != nil {
		res.MonotonicRaw, res.MonotonicRawOk = c.monotonicRaw.Update(parked)
	}

	return res
}

// MonotonicRawEnabled implements Clocks.MonotonicRawEnabled.
func (c *CalibratedClocks) MonotonicRawEnabled() bool {
	return c.monotonicRaw != nil
}

// GetTime implements Clocks.GetTime.
//
// +checklocksexclude:c.monotonic.mu
// +checklocksexclude:c.realtime.mu
// +checklocksexclude:c.monotonicRaw.mu
func (c *CalibratedClocks) GetTime(id ClockID) (int64, error) {
	switch id {
	case Monotonic:
		return c.monotonic.GetTime()
	case Realtime:
		return c.realtime.GetTime()
	case MonotonicRaw:
		if c.monotonicRaw != nil {
			return c.monotonicRaw.GetTime()
		}
		return 0, linuxerr.EINVAL
	default:
		return 0, linuxerr.EINVAL
	}
}

// TSCSnapshot implements Clocks.TSCSnapshot.
//
// +checklocksexclude:c.realtime.mu
func (c *CalibratedClocks) TSCSnapshot() (TSCSnapshot, bool) {
	rt := c.realtime
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	if len(rt.ref.samples) < 2 || rt.measuredFrequency == 0 {
		return TSCSnapshot{}, false
	}
	newest := rt.ref.samples[len(rt.ref.samples)-1]
	return TSCSnapshot{
		Cycle:        uint64(newest.after),
		RealtimeNsec: uint64(newest.ref),
		Frequency:    rt.measuredFrequency,
	}, true
}
