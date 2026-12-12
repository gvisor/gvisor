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

package kernel

import (
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
)

func TestRestrictedKernelLogRequiresRootNamespaceSyslog(t *testing.T) {
	ns := auth.NewRootUserNamespace()
	k := Kernel{rootUserNamespace: ns}
	creds := auth.NewRootCredentials(ns)
	creds.EffectiveCaps = auth.CapabilitySetOf(linux.CAP_SYS_ADMIN)
	if k.CanReadKernelLog(creds) {
		t.Error("CAP_SYS_ADMIN alone permitted a restricted log action")
	}
	creds.EffectiveCaps = auth.CapabilitySetOf(linux.CAP_SYSLOG)
	if !k.CanReadKernelLog(creds) {
		t.Error("CAP_SYSLOG alone did not permit a restricted log action")
	}
	if k.CanReadKernelLog(auth.NewRootCredentials(auth.NewRootUserNamespace())) {
		t.Error("capabilities outside the kernel's root namespace permitted a restricted log action")
	}
}

func TestKernelLogDescriptorEviction(t *testing.T) {
	var log KernelLog
	log.mu.Lock()
	for range maxKernelLogRecords + 3 {
		log.appendLocked(KernelLogRecord{})
	}
	log.mu.Unlock()

	for seq := uint64(0); seq < maxKernelLogRecords+3; seq++ {
		record, ok := log.Lookup(seq)
		if !ok || record.Seq != max(3, seq) {
			t.Fatalf("Lookup(%d) found seq %d, ok %t; want %d, true", seq, record.Seq, ok, max(3, seq))
		}
	}
	if _, ok := log.Lookup(maxKernelLogRecords + 3); ok {
		t.Fatal("Lookup returned the next sequence before append")
	}
}

func TestKernelLogEvictionResetsPartialStreamRead(t *testing.T) {
	var log KernelLog
	const blockSize = 1024
	text := strings.Repeat("z", blockSize-8-2)
	log.mu.Lock()
	log.appendLocked(KernelLogRecord{priority: 6, text: text})
	log.mu.Unlock()
	var data []byte
	copyRecord := func(record []byte) error {
		data = append(data, record...)
		return nil
	}
	if _, err := log.ReadSyslog(2, copyRecord); err != nil || string(data) != "<6" {
		t.Fatalf("initial partial read = %q, err = %v; want %q, nil", data, err, "<6")
	}

	log.mu.Lock()
	for range KernelLogBufLen/blockSize - 1 {
		log.appendLocked(KernelLogRecord{priority: 14, text: text})
	}
	log.mu.Unlock()

	if got, want := log.FirstSeq(), uint64(1); got != want {
		t.Fatalf("oldest seq = %d, want %d when a block ends exactly at the ring boundary", got, want)
	}
	data = data[:0]
	if _, err := log.ReadSyslog(4, copyRecord); err != nil || string(data) != "<14>" {
		t.Fatalf("partial read after eviction = %q, err = %v; want %q, nil", data, err, "<14>")
	}
}

func TestKernelLogSnapshotSelectsWholeRecentRecords(t *testing.T) {
	var log KernelLog
	log.mu.Lock()
	log.appendLocked(KernelLogRecord{usec: 200000, priority: 6, text: "older"})
	log.appendLocked(KernelLogRecord{usec: 200000, priority: 14, text: "newer"})
	log.mu.Unlock()

	want := "<14>[    0.200000] newer\n"
	var data []byte
	copyRecord := func(record []byte) error {
		data = append(data, record...)
		return nil
	}
	if _, err := log.SyslogSnapshot(len(want)-1, copyRecord); err != nil || len(data) != 0 {
		t.Fatalf("snapshot with insufficient room = %q, err = %v; want no partial record, nil", data, err)
	}
	if _, err := log.ClearSyslogSnapshot(len(want), copyRecord); err != nil || string(data) != want {
		t.Fatalf("read-and-clear snapshot = %q, err = %v; want %q, nil", data, err, want)
	}
	data = data[:0]
	if _, err := log.SyslogSnapshot(1024, copyRecord); err != nil || len(data) != 0 {
		t.Fatalf("snapshot after clear = %q, err = %v; want no visible records, nil", data, err)
	}
	if first := log.FirstSeq(); first != 0 {
		t.Fatalf("first retained sequence after clear = %d, want 0", first)
	}
}

func TestKernelLogReadClearFollowsAppendsDuringCopy(t *testing.T) {
	var log KernelLog
	log.mu.Lock()
	log.appendLocked(KernelLogRecord{priority: 6, text: "first"})
	log.mu.Unlock()

	var data []byte
	n, err := log.ClearSyslogSnapshot(1024, func(record []byte) error {
		if len(data) == 0 {
			log.mu.Lock()
			log.appendLocked(KernelLogRecord{priority: 6, text: "next"})
			log.mu.Unlock()
		}
		data = append(data, record...)
		return nil
	})
	want := "<6>[    0.000000] first\n<6>[    0.000000] next\n"
	if err != nil || n != len(want) || string(data) != want || log.ClearSeq() != 2 {
		t.Fatalf("read-clear during append = (%d, %v), data %q, clear seq %d; want (%d, nil), %q, 2", n, err, data, log.ClearSeq(), len(want), want)
	}
}

func TestKernelLogFaultingReadClearPublishesItsOwnCursor(t *testing.T) {
	var log KernelLog
	log.mu.Lock()
	log.appendLocked(KernelLogRecord{priority: 6, text: "first"})
	log.appendLocked(KernelLogRecord{priority: 6, text: "faulting"})
	log.mu.Unlock()

	copies := 0
	n, err := log.ClearSyslogSnapshot(1024, func([]byte) error {
		copies++
		if copies == 1 {
			log.Clear()
			return nil
		}
		return linuxerr.EFAULT
	})
	if n != 0 || !linuxerr.Equals(linuxerr.EFAULT, err) || log.ClearSeq() != 1 {
		t.Fatalf("faulting read-clear after concurrent clear = (%d, %v), clear seq %d; want (0, EFAULT), 1", n, err, log.ClearSeq())
	}
}

func TestKmsgRateLimitIsPerOpenAndResetsAtWindowBoundary(t *testing.T) {
	var first, second KmsgRateLimit
	for i := 0; i < 10; i++ {
		if !first.allow(time.Second) {
			t.Fatalf("first.allow(time.Second) call %d = false, want true within initial burst", i+1)
		}
	}
	if first.allow(2 * time.Second) {
		t.Fatalf("first.allow(2*time.Second) = true, want false after initial burst")
	}
	if !second.allow(2 * time.Second) {
		t.Fatalf("second.allow(2*time.Second) = false, want true for an independent limiter")
	}
	if first.allow(6*time.Second - time.Nanosecond) {
		t.Fatalf("first.allow(6*time.Second-time.Nanosecond) = true, want false before window boundary")
	}
	if !first.allow(6 * time.Second) {
		t.Fatalf("first.allow(6*time.Second) = false, want true at window boundary")
	}
}

func newTestKernelLog(t *testing.T) *KernelLog {
	t.Helper()
	_, params := stateTestClocklessTimekeeper(t)
	tk := NewTimekeeper()
	tk.SetClocks(&mockClocks{}, params)
	t.Cleanup(tk.Destroy)
	return &KernelLog{clock: tk}
}

func TestKmsgClearPreservesPendingRecord(t *testing.T) {
	log := newTestKernelLog(t)
	var limit KmsgRateLimit
	n, err := log.WriteDevkmsg(&limit, 1, func(buf []byte) error {
		buf[0] = 'x'
		return nil
	})
	if n != 1 || err != nil {
		t.Fatalf("write = %d, %v; want 1, nil", n, err)
	}
	if log.SyslogReadable() || log.SyslogUnreadSize() != 0 {
		t.Fatal("unterminated record made the syslog stream readable")
	}
	var data []byte
	collect := func(record []byte) error {
		data = append(data, record...)
		return nil
	}
	if n, err := log.ReadSyslog(1024, collect); n != 0 || err != nil {
		t.Fatalf("pending stream read = %d, %v; want 0, nil", n, err)
	}
	if n, err := log.ClearSyslogSnapshot(1024, collect); n != 0 || err != nil {
		t.Fatalf("pending read-clear = %d, %v; want 0, nil", n, err)
	}
	log.Clear()
	log.Printk(LogInfo, "next")
	want := "<8>[    0.000000] x\n<6>[    0.000000] next\n"
	if _, err := log.SyslogSnapshot(1024, collect); err != nil || string(data) != want {
		t.Fatalf("snapshot after clear and reservation = %q, %v; want %q, nil", data, err, want)
	}
}

func TestKmsgRateLimitedWriteDoesNotTouchPayload(t *testing.T) {
	log := newTestKernelLog(t)
	var limit KmsgRateLimit
	faults := 0
	fault := func([]byte) error {
		faults++
		return linuxerr.EFAULT
	}
	if n, err := log.WriteDevkmsg(&limit, 1, fault); n != 0 || !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Fatalf("admitted faulting write: got (%d, %v), want (0, EFAULT)", n, err)
	}
	for range 9 {
		if n, err := log.WriteDevkmsg(&limit, 1, func(buf []byte) error {
			buf[0] = '\n'
			return nil
		}); n != 1 || err != nil {
			t.Fatalf("admitted write: got (%d, %v), want (1, nil)", n, err)
		}
	}
	if n, err := log.WriteDevkmsg(&limit, 1, fault); n != 1 || err != nil {
		t.Fatalf("suppressed faulting write: got (%d, %v), want (1, nil)", n, err)
	}
	if faults != 1 || log.NextSeq() != 9 {
		t.Fatalf("faulting copies = %d, next sequence = %d; want 1 copy and 9 records", faults, log.NextSeq())
	}
}

func BenchmarkKernelLogAppend(b *testing.B) {
	var log KernelLog
	log.mu.Lock()
	defer log.mu.Unlock()
	for b.Loop() {
		log.appendLocked(KernelLogRecord{priority: 6, text: "kernel log benchmark"})
	}
}
