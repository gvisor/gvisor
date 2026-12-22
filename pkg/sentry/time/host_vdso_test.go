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

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// probeReadsStubAddr returns the address of a clock_gettime function that
// returns 0 without system calls.
func probeReadsStubAddr() uintptr

// probeSyscallStubAddr returns the address of a clock_gettime function that
// makes the clock_gettime system call.
func probeSyscallStubAddr() uintptr

func TestProbeHostVDSO(t *testing.T) {
	for _, tc := range []struct {
		name string
		fn   uintptr
		want bool
	}{
		{name: "reads", fn: probeReadsStubAddr(), want: true},
		{name: "syscall", fn: probeSyscallStubAddr(), want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Each probe uses a new process, so the filter of an earlier
			// probe does not affect it.
			for range 2 {
				if got, err := probeHostVDSO(tc.fn); err != nil || got != tc.want {
					t.Errorf("probeHostVDSO() = (%t, %v), want (%t, nil)", got, err, tc.want)
				}
			}
		})
	}
	t.Run("host", func(t *testing.T) {
		reads, err := probeHostVDSO(0)
		if err != nil {
			t.Fatalf("probeHostVDSO() failed: %v", err)
		}
		t.Logf("The host VDSO reads the clock without system calls: %t", reads)
		if cached, known := HostVDSOReadsClock(); !known || cached != reads {
			t.Errorf("HostVDSOReadsClock() = (%t, %t), want (%t, true)", cached, known, reads)
		}
	})
}

func TestHostClocksOrder(t *testing.T) {
	c := NewHostClocks(true /* monotonicRawEnabled */)
	if _, err := c.GetTime(Realtime); err != nil {
		t.Errorf("GetTime(Realtime) failed: %v", err)
	}
	// Realtime can step backward, so only these clocks have an order.
	for _, id := range []ClockID{Monotonic, MonotonicRaw} {
		var before, after unix.Timespec
		if err := unix.ClockGettime(int32(id), &before); err != nil {
			t.Fatalf("ClockGettime(%v) failed: %v", id, err)
		}
		now, err := c.GetTime(id)
		if err != nil {
			t.Fatalf("GetTime(%v) failed: %v", id, err)
		}
		if err := unix.ClockGettime(int32(id), &after); err != nil {
			t.Fatalf("ClockGettime(%v) failed: %v", id, err)
		}
		if now < before.Nano() || now > after.Nano() {
			t.Errorf("GetTime(%v) = %d, want in [%d, %d]", id, now, before.Nano(), after.Nano())
		}
	}
	if _, err := NewHostClocks(false).GetTime(MonotonicRaw); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("GetTime(MonotonicRaw) with MonotonicRaw disabled: got error %v, want %v", err, linuxerr.EINVAL)
	}
}

// TestHostClocksTSCSnapshot tests that Update returns no parameters, but
// calibrates the clock for TSCSnapshot.
func TestHostClocksTSCSnapshot(t *testing.T) {
	c := NewHostClocks(true /* monotonicRawEnabled */)
	// The cycle counter runs at 2 GHz.
	c.realtime = newTestCalibratedClock([]sample{
		{before: 200000, after: 200010, ref: 100000},
		{before: 400000, after: 400010, ref: 200000},
	}, nil)
	update := func() {
		t.Helper()
		if res := c.Update(false /* parked */); res != (UpdateResult{}) {
			t.Errorf("Update() = %+v, want no parameters", res)
		}
	}

	// The calibration needs two samples.
	update()
	if s, ok := c.TSCSnapshot(); ok {
		t.Errorf("TSCSnapshot() after one Update = (%+v, true), want no snapshot", s)
	}
	update()
	want := TSCSnapshot{Cycle: 400010, RealtimeNsec: 200000, Frequency: 2000000000}
	if s, ok := c.TSCSnapshot(); !ok || s != want {
		t.Errorf("TSCSnapshot() after two Updates = (%+v, %t), want (%+v, true)", s, ok, want)
	}
}
