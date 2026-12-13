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

package kernel

import (
	"fmt"
	"strings"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	// KernelLogBufLen is the kernel log's text budget in bytes.
	KernelLogBufLen = 128 << 10

	// KernelLogRecordMax bounds record text and /dev/kmsg write payloads.
	KernelLogRecordMax = 1024

	maxKernelLogRecords = KernelLogBufLen / 32

	kernelLogFormattedMax = 2048
)

// Kernel message severity levels.
const (
	LogEmerg = iota
	LogAlert
	LogCrit
	LogErr
	LogWarning
	LogNotice
	LogInfo
	LogDebug
)

// KernelLog is the guest's log for one Kernel. It never reads from the host's
// kernel log or forwards guest writes to the host log.
//
// +stateify savable
type KernelLog struct {
	clock         *Timekeeper
	queue         waiter.Queue
	dmesgRestrict atomicbitops.Bool
	devkmsgMode   atomicbitops.Int32

	mu sync.Mutex `state:"nosave"`
	// Live records are indexed by sequence number modulo len(records).
	// +checklocks:mu
	records []KernelLogRecord
	// +checklocks:mu
	usedBytes int
	// +checklocks:mu
	dataHead int
	// +checklocks:mu
	firstSeq uint64
	// nextSeq excludes the unfinalized tail, if any; reserveSeq includes it.
	// +checklocks:mu
	nextSeq uint64
	// +checklocks:mu
	reserveSeq uint64
	// +checklocks:mu
	clearSeq uint64
	// +checklocks:mu
	syslogSeq uint64
	// +checklocks:mu
	syslogPartial int
	// +checklocks:mu
	devkmsgText string
	// +checklocks:mu
	levels [4]int32
	// +checklocks:mu
	savedConsole int32
	// +checklocks:mu
	hasSavedConsole bool
}

// KernelLogRecord is one retained message, excluding the terminating newline.
//
// +stateify savable
type KernelLogRecord struct {
	Seq          uint64
	usec         int64
	priority     uint16
	blockBytes   uint16
	unterminated bool
	text         string
}

// Printk appends Sentry-generated text with the given severity. Each line is
// stored as a separate record.
func (l *KernelLog) Printk(level int, text string) {
	l.emit(0, level, text)
}

// Printkf appends a formatted Sentry message with the given severity.
func (l *KernelLog) Printkf(level int, format string, args ...any) {
	l.Printk(level, fmt.Sprintf(format, args...))
}

func (l *KernelLog) emit(facility, level int, text string) {
	l.mu.Lock()
	record := l.newRecordLocked(facility, level)
	cloneLines := len(text) > KernelLogRecordMax
	text = strings.TrimSuffix(text, "\n")
	for {
		line, rest, more := strings.Cut(text, "\n")
		line = line[:min(len(line), KernelLogRecordMax)]
		if cloneLines {
			line = strings.Clone(line)
		}
		record.text = line
		l.appendLocked(record)
		if !more {
			break
		}
		text = rest
	}
	l.mu.Unlock()
	l.queue.Notify(waiter.ReadableEvents | waiter.EventErr | waiter.EventPri)
}

// +checklocks:l.mu
func (l *KernelLog) newRecordLocked(facility, level int) KernelLogRecord {
	if level < 0 {
		level = int(l.levels[1])
	}
	return KernelLogRecord{
		usec:     int64(l.uptime() / time.Microsecond),
		priority: uint16(facility<<3 | (level & 7)),
	}
}

func (l *KernelLog) uptime() time.Duration {
	return max(0, time.Duration(l.clock.monotonicClock.Now().Nanoseconds()))
}

// +checklocks:l.mu
func (l *KernelLog) appendLocked(rec KernelLogRecord) {
	const idBytes = 8
	textBytes := len(rec.text) + 1
	if !rec.unterminated {
		textBytes++
	}
	blockBytes := (min(textBytes, KernelLogRecordMax) + idBytes + idBytes - 1) &^ (idBytes - 1)
	if remaining := KernelLogBufLen - l.dataHead; blockBytes >= remaining {
		blockBytes += remaining
	}
	for l.usedBytes+blockBytes > KernelLogBufLen || l.reserveSeq-l.firstSeq == maxKernelLogRecords {
		i := l.firstSeq % uint64(len(l.records))
		l.usedBytes -= int(l.records[i].blockBytes)
		l.records[i] = KernelLogRecord{}
		l.firstSeq++
	}
	if l.reserveSeq-l.firstSeq == uint64(len(l.records)) {
		records := make([]KernelLogRecord, max(16, 2*len(l.records)))
		for seq := l.firstSeq; seq < l.reserveSeq; seq++ {
			records[seq%uint64(len(records))] = l.recordLocked(seq)
		}
		l.records = records
	}
	rec.Seq = l.reserveSeq
	rec.blockBytes = uint16(blockBytes)
	l.records[rec.Seq%uint64(len(l.records))] = rec
	l.usedBytes += blockBytes
	l.dataHead = (l.dataHead + blockBytes) % KernelLogBufLen
	l.reserveSeq++
	l.nextSeq = rec.Seq
	if !rec.unterminated {
		l.nextSeq++
	}
}

// +checklocks:l.mu
func (l *KernelLog) recordLocked(seq uint64) KernelLogRecord {
	return l.records[seq%uint64(len(l.records))]
}

// FirstSeq returns the oldest retained record's sequence, or NextSeq if empty.
func (l *KernelLog) FirstSeq() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.firstSeq
}

// NextSeq returns the sequence immediately after the last finalized record.
func (l *KernelLog) NextSeq() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.nextSeq
}

// ClearSeq returns the sequence number recorded by the last syslog clear.
func (l *KernelLog) ClearSeq() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.clearSeq
}

// Lookup returns the first retained, finalized record at or after seq.
func (l *KernelLog) Lookup(seq uint64) (KernelLogRecord, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if seq >= l.nextSeq {
		return KernelLogRecord{}, false
	}
	return l.recordLocked(max(seq, l.firstSeq)), true
}

// Clear hides current records from subsequent syslog snapshots without
// discarding them from the stream or /dev/kmsg readers.
func (l *KernelLog) Clear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.clearSeq = l.nextSeq
}

// EventRegister registers a waiter for records appended to the log.
func (l *KernelLog) EventRegister(e *waiter.Entry) error {
	l.queue.EventRegister(e)
	return nil
}

// EventUnregister removes a previously registered waiter.
func (l *KernelLog) EventUnregister(e *waiter.Entry) {
	l.queue.EventUnregister(e)
}

// DmesgRestrict returns the kernel.dmesg_restrict setting.
func (l *KernelLog) DmesgRestrict() bool {
	return l.dmesgRestrict.Load()
}

// SetDmesgRestrict sets kernel.dmesg_restrict.
func (l *KernelLog) SetDmesgRestrict(restrict bool) {
	l.dmesgRestrict.Store(restrict)
}

// CanReadKernelLog reports whether creds can perform restricted log operations.
func (k *Kernel) CanReadKernelLog(creds *auth.Credentials) bool {
	return creds.HasCapabilityIn(linux.CAP_SYSLOG, k.rootUserNamespace)
}

// PrintkLevels returns the current, default-message, minimum, and default
// console log levels, in /proc/sys/kernel/printk order.
func (l *KernelLog) PrintkLevels() [4]int32 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.levels
}

// SetPrintkLevels changes the supplied prefix of /proc/sys/kernel/printk.
func (l *KernelLog) SetPrintkLevels(levels []int32) {
	l.mu.Lock()
	defer l.mu.Unlock()
	copy(l.levels[:], levels)
}

func (l *KernelLog) SetPrintkLevel(index int, level int32) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.levels[index] = level
}

// SetConsoleLevel sets the current console level to a requested level of 1..8,
// subject to the configured minimum.
func (l *KernelLog) SetConsoleLevel(level int32) bool {
	if level < 1 || level > 8 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.levels[0] = max(level, l.levels[2])
	l.hasSavedConsole = false
	return true
}

// ConsoleOff selects the minimum console level. A previous level of -1
// means there is no level to restore.
func (l *KernelLog) ConsoleOff() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.hasSavedConsole {
		l.savedConsole = l.levels[0]
		l.hasSavedConsole = l.savedConsole != -1
	}
	l.levels[0] = l.levels[2]
}

// ConsoleOn restores the level saved by ConsoleOff.
func (l *KernelLog) ConsoleOn() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hasSavedConsole {
		l.levels[0] = l.savedConsole
		l.hasSavedConsole = false
	}
}

// SyslogSnapshot copies the newest whole records that fit in size bytes.
// copyRecord must not retain the bytes passed to it.
func (l *KernelLog) SyslogSnapshot(size int, copyRecord func([]byte) error) (int, error) {
	n, _, err := l.copySyslogSnapshot(size, copyRecord)
	return n, err
}

// ClearSyslogSnapshot copies the snapshot and clears up to the resulting cursor.
// On a copy error it leaves the faulting record visible. copyRecord must not
// retain the bytes passed to it.
func (l *KernelLog) ClearSyslogSnapshot(size int, copyRecord func([]byte) error) (int, error) {
	n, seq, err := l.copySyslogSnapshot(size, copyRecord)
	l.mu.Lock()
	l.clearSeq = seq
	l.mu.Unlock()
	return n, err
}

func (l *KernelLog) copySyslogSnapshot(size int, copyRecord func([]byte) error) (int, uint64, error) {
	l.mu.Lock()
	oldest := max(l.firstSeq, l.clearSeq)
	seq, total := l.nextSeq, 0
	for seq > oldest {
		n := l.recordLocked(seq - 1).syslogLen()
		if n > size-total {
			break
		}
		total += n
		seq--
	}
	l.mu.Unlock()

	var buf [kernelLogFormattedMax]byte
	copied := 0
	for {
		rec, ok := l.Lookup(seq)
		if !ok {
			return copied, seq, nil
		}
		line := rec.appendSyslog(buf[:0])
		if len(line) > size-copied {
			// A record that arrived during the dump need not fit. Like
			// Linux syslog_print_all, leave the preceding record visible.
			if seq != 0 {
				seq--
			}
			return copied, seq, nil
		}
		if err := copyRecord(line); err != nil {
			return 0, seq, err
		}
		copied += len(line)
		seq = rec.Seq + 1
	}
}

// ReadSyslog consumes one attempted record or fragment before each copy,
// including a faulting copy. copyRecord must not retain its argument.
// With a positive size, (0, nil) means the caller can wait and retry.
func (l *KernelLog) ReadSyslog(size int, copyRecord func([]byte) error) (int, error) {
	var buf [kernelLogFormattedMax]byte
	copied := 0
	for copied < size {
		l.mu.Lock()
		if l.syslogSeq < l.firstSeq {
			l.syslogSeq = l.firstSeq
			l.syslogPartial = 0
		}
		if l.syslogSeq == l.nextSeq {
			l.mu.Unlock()
			break
		}
		line := l.recordLocked(l.syslogSeq).appendSyslog(buf[:0])[l.syslogPartial:]
		switch {
		case len(line) <= size-copied:
			l.syslogSeq++
			l.syslogPartial = 0
		case copied == 0:
			line = line[:size]
			l.syslogPartial += size
		default:
			l.mu.Unlock()
			return copied, nil
		}
		l.mu.Unlock()
		if err := copyRecord(line); err != nil {
			if copied == 0 {
				return 0, err
			}
			return copied, nil
		}
		copied += len(line)
	}
	return copied, nil
}

// SyslogReadable reports whether the shared syslog cursor has unread data.
func (l *KernelLog) SyslogReadable() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.syslogSeq < l.nextSeq
}

// SyslogUnreadSize returns the number of unread bytes in the global stream.
func (l *KernelLog) SyslogUnreadSize() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	var total int
	if l.syslogSeq >= l.firstSeq {
		total -= l.syslogPartial
	}
	for seq := max(l.firstSeq, l.syslogSeq); seq < l.nextSeq; seq++ {
		total += l.recordLocked(seq).syslogLen()
	}
	return total
}

func (r KernelLogRecord) appendSyslog(dst []byte) []byte {
	var prefixBuf [32]byte
	prefix := fmt.Appendf(prefixBuf[:0], "<%d>[%5d.%06d] ", r.priority, r.usec/1e6, r.usec%1e6)
	limit := len(dst) + kernelLogFormattedMax - 1
	text := r.text
	for {
		line, rest, more := strings.Cut(text, "\n")
		if len(dst)+len(prefix)+len(line)+1 > limit {
			return dst
		}
		dst = append(dst, prefix...)
		dst = append(dst, line...)
		dst = append(dst, '\n')
		if !more {
			return dst
		}
		text = rest
	}
}

// syslogLen estimates the complete multiline encoding before formatting truncation.
func (r KernelLogRecord) syslogLen() int {
	digits := func(n int64) int {
		d := 1
		for ; n >= 10; n /= 10 {
			d++
		}
		return d
	}
	prefixLen := 12 + digits(int64(r.priority)) + max(5, digits(r.usec/1e6))
	return prefixLen*(strings.Count(r.text, "\n")+1) + len(r.text) + 1
}
