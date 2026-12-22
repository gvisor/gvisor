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
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// HostClocks is a Clocks that reads the host clocks for every GetTime. Its
// Update returns no parameters, so the VDSO makes system calls. It calibrates
// the cycle counter against CLOCK_REALTIME only for TSCSnapshot.
//
// Use it if the host VDSO makes system calls (see HostVDSOReadsClock): then
// the host kernel does not use the cycle counter for its clocks, for example
// because it does not trust the cycle counter to be synchronized across CPUs.
// CalibratedClocks computes all clocks from the cycle counter. If the counter
// is not synchronized across CPUs, these clocks can go backward when their
// reader moves to another CPU.
type HostClocks struct {
	monotonicRawEnabled bool

	// realtime is used only for TSCSnapshot.
	realtime *CalibratedClock
}

// NewHostClocks returns a HostClocks. If monotonicRawEnabled is true, host
// CLOCK_MONOTONIC_RAW is a distinct clock (addressable as MonotonicRaw).
func NewHostClocks(monotonicRawEnabled bool) *HostClocks {
	return &HostClocks{
		monotonicRawEnabled: monotonicRawEnabled,
		realtime:            NewCalibratedClock(Realtime),
	}
}

// Update implements Clocks.Update.
func (c *HostClocks) Update(parked bool) UpdateResult {
	c.realtime.Update(parked)
	return UpdateResult{}
}

// GetTime implements Clocks.GetTime.
func (c *HostClocks) GetTime(id ClockID) (int64, error) {
	switch id {
	case Monotonic, Realtime:
	case MonotonicRaw:
		if !c.monotonicRawEnabled {
			return 0, linuxerr.EINVAL
		}
	default:
		return 0, linuxerr.EINVAL
	}
	var ts unix.Timespec
	if ret := vdsoClockGettime(id, &ts); ret != 0 {
		return 0, linuxerr.ErrorFromUnix(unix.Errno(-ret))
	}
	return ts.Nano(), nil
}

// MonotonicRawEnabled implements Clocks.MonotonicRawEnabled.
func (c *HostClocks) MonotonicRawEnabled() bool {
	return c.monotonicRawEnabled
}

// TSCSnapshot implements Clocks.TSCSnapshot.
func (c *HostClocks) TSCSnapshot() (TSCSnapshot, bool) {
	return c.realtime.tscSnapshot()
}
