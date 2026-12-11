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
	"strconv"
	"strings"
	"time"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/waiter"
)

// KernelLogReader tracks the descriptor lifetime and waiters of one open
// /dev/kmsg or /proc/kmsg file. A blocked read keeps the file description
// alive, so Release is too late to wake it.
//
// +stateify savable
type KernelLogReader struct {
	vfs.FileDescriptionDefaultImpl
	Log *KernelLog

	descriptors atomicbitops.Int64
	mu          sync.Mutex `state:"nosave"`
	entry       waiter.Entry
	waiters     waiter.Queue
}

// NewReader returns a reader that is usable before its first FD installation.
func (l *KernelLog) NewReader() KernelLogReader {
	return KernelLogReader{Log: l, descriptors: atomicbitops.FromInt64(-1)}
}

func (r *KernelLogReader) descriptorInstalled() {
	if !r.descriptors.CompareAndSwap(-1, 1) {
		r.descriptors.Add(1)
	}
}

func (r *KernelLogReader) descriptorRemoved() {
	if r.descriptors.Add(-1) == 0 {
		r.waiters.Notify(waiter.ReadableEvents | waiter.EventHUp)
	}
}

// Closed reports whether the last descriptor has been removed.
func (r *KernelLogReader) Closed() bool {
	return r.descriptors.Load() == 0
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (*KernelLogReader) Epollable() bool { return true }

// EventRegister subscribes to log appends only while this file has waiters.
func (r *KernelLogReader) EventRegister(e *waiter.Entry) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.waiters.IsEmpty() {
		r.entry.Init(r, waiter.ReadableEvents | waiter.EventErr | waiter.EventPri)
		r.Log.queue.EventRegister(&r.entry)
	}
	r.waiters.EventRegister(e)
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (r *KernelLogReader) EventUnregister(e *waiter.Entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.waiters.EventUnregister(e)
	if r.waiters.IsEmpty() {
		r.Log.queue.EventUnregister(&r.entry)
	}
}

// NotifyEvent forwards log appends to this file's waiters.
func (r *KernelLogReader) NotifyEvent(mask waiter.EventMask) {
	r.waiters.Notify(mask)
}

// KmsgRecordSize bounds an encoded /dev/kmsg record.
const KmsgRecordSize = kernelLogFormattedMax

// DevkmsgMode is the write policy for /dev/kmsg.
//
// +stateify savable
type DevkmsgMode int32

const (
	// DevkmsgRatelimit applies the per-open write rate limit.
	DevkmsgRatelimit DevkmsgMode = iota
	// DevkmsgOn allows writes without rate limiting.
	DevkmsgOn
	// DevkmsgOff denies opens and discards writes through existing file descriptions.
	DevkmsgOff
)

func (m DevkmsgMode) String() string {
	switch m {
	case DevkmsgOn:
		return "on"
	case DevkmsgOff:
		return "off"
	default:
		return "ratelimit"
	}
}

// DevkmsgMode returns kernel.printk_devkmsg.
func (l *KernelLog) DevkmsgMode() DevkmsgMode {
	return DevkmsgMode(l.devkmsgMode.Load())
}

// SetDevkmsgMode updates kernel.printk_devkmsg.
func (l *KernelLog) SetDevkmsgMode(mode DevkmsgMode) {
	l.devkmsgMode.Store(int32(mode))
}

// AppendKmsg appends a record in /dev/kmsg format (priority,seq,usec,-;text).
func (r KernelLogRecord) AppendKmsg(dst []byte) []byte {
	limit := len(dst) + KmsgRecordSize
	dst = strconv.AppendUint(dst, uint64(r.priority), 10)
	dst = append(dst, ',')
	dst = strconv.AppendUint(dst, r.Seq, 10)
	dst = append(dst, ',')
	dst = strconv.AppendInt(dst, r.usec, 10)
	dst = append(dst, ",-;"...)
	const hex = "0123456789abcdef"
	for i := range len(r.text) {
		if len(dst) == limit {
			break
		}
		c := r.text[i]
		if c < ' ' || c >= 127 || c == '\\' {
			escaped := [4]byte{'\\', 'x', hex[c>>4], hex[c&15]}
			dst = append(dst, escaped[:min(len(escaped), limit-len(dst)-1)]...)
		} else {
			dst = append(dst, c)
		}
	}
	if len(dst) < limit {
		dst = append(dst, '\n')
	}
	return dst
}

// KmsgRateLimit is the rate limiter for one open file description.
//
// +stateify savable
type KmsgRateLimit struct {
	mu sync.Mutex `state:"nosave"`
	// +checklocks:mu
	end time.Duration
	// +checklocks:mu
	accepted int
	// +checklocks:mu
	missed uint64
}

func (r *KmsgRateLimit) allow(now time.Duration) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now >= r.end {
		r.end = now + 5*time.Second
		r.accepted = 0
	}
	if r.accepted == 10 {
		r.missed++
		return false
	}
	r.accepted++
	return true
}

// WriteDevkmsg applies the per-open write policy before requesting any bytes.
// copyPayload must fill its buffer on success and must not retain it.
func (l *KernelLog) WriteDevkmsg(limit *KmsgRateLimit, size int, copyPayload func([]byte) error) (int, error) {
	if size > KernelLogRecordMax {
		return 0, linuxerr.EINVAL
	}
	switch l.DevkmsgMode() {
	case DevkmsgOff:
		return size, nil
	case DevkmsgRatelimit:
		if !limit.allow(l.uptime()) {
			return size, nil
		}
	}
	var buf [KernelLogRecordMax]byte
	if err := copyPayload(buf[:size]); err != nil {
		return 0, err
	}
	facility, level := 1, -1
	text, _, _ := strings.Cut(string(buf[:size]), "\x00")
	if rest, ok := strings.CutPrefix(text, "<"); ok {
		var priority uint32
		i := 0
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			priority = priority*10 + uint32(rest[i]-'0')
			i++
		}
		if i < len(rest) && rest[i] == '>' {
			if f := int(priority >> 3 & 0xff); f != 0 {
				facility = f
			}
			level = int(priority & 7)
			text = rest[i+1:]
		}
	}
	text = strings.TrimSuffix(text[:min(len(text), KernelLogRecordMax-1)], "\n")
	l.mu.Lock()
	record := l.newRecordLocked(facility, level)
	record.text = text
	l.appendLocked(record)
	l.mu.Unlock()
	l.queue.Notify(waiter.ReadableEvents | waiter.EventErr | waiter.EventPri)
	return size, nil
}

// CloseDevkmsg emits a summary if this open file description dropped writes.
//
// Preconditions: No other caller is using limit.
func (l *KernelLog) CloseDevkmsg(limit *KmsgRateLimit) {
	limit.mu.Lock()
	missed := limit.missed
	limit.mu.Unlock()
	if missed != 0 {
		l.Printkf(LogWarning, "kmsg: %d messages suppressed due to ratelimiting", missed)
	}
}
