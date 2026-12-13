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
	"bytes"
	"strconv"
	"strings"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// KmsgRecordSize bounds an encoded /dev/kmsg record.
const KmsgRecordSize = kernelLogFormattedMax

func CheckLogIterFlags(flags uint32) error {
	if flags&^linux.RWF_SUPPORTED != 0 {
		return linuxerr.EOPNOTSUPP
	}
	if flags&linux.RWF_APPEND != 0 && flags&linux.RWF_NOAPPEND != 0 {
		return linuxerr.EINVAL
	}
	if flags&(linux.RWF_NOWAIT|linux.RWF_ATOMIC|linux.RWF_DONTCACHE) != 0 {
		return linuxerr.EOPNOTSUPP
	}
	return nil
}

func ReadKmsgSegments(ctx context.Context, dst usermem.IOSequence, flags uint32, read func(context.Context, usermem.IOSequence) (int64, error)) (int64, error) {
	if flags&^linux.RWF_HIPRI != 0 {
		return 0, linuxerr.EOPNOTSUPP
	}
	if dst.Addrs.NumRanges() <= 1 {
		return read(ctx, dst)
	}
	var total int64
	for dst.NumBytes() != 0 {
		segment := dst
		segment.Addrs = hostarch.AddrRangeSeqOf(dst.Addrs.Head())
		n, err := read(ctx, segment)
		if err != nil && total != 0 && !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			break
		}
		total += n
		if err != nil || n != segment.NumBytes() {
			return total, err
		}
		dst.Addrs = dst.Addrs.Tail()
		for !dst.Addrs.IsEmpty() && dst.Addrs.Head().Length() == 0 {
			dst.Addrs = dst.Addrs.Tail()
		}
	}
	return total, nil
}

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
	l.mu.Lock()
	defer l.mu.Unlock()
	l.devkmsgText = mode.String()
	l.devkmsgMode.Store(int32(mode))
}

func (l *KernelLog) DevkmsgSetting() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.devkmsgText
}

func (l *KernelLog) WriteDevkmsgSetting(data []byte, offset int64) (int64, error) {
	if offset < 0 {
		return offset, linuxerr.EINVAL
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	text, next := l.devkmsgText, offset
	if offset <= int64(len(text)) {
		next += int64(len(data))
		part := data[:min(len(data), len("ratelimit")-int(offset))]
		if end := bytes.IndexAny(part, "\x00\n"); end >= 0 {
			part = part[:end]
		}
		text = text[:offset] + string(part)
	}
	for _, mode := range [...]DevkmsgMode{DevkmsgOn, DevkmsgOff, DevkmsgRatelimit} {
		prefix := mode.String()
		if len(data) == len(prefix)+1 && strings.HasPrefix(text, prefix) {
			l.devkmsgText = text
			l.devkmsgMode.Store(int32(mode))
			return next, nil
		}
	}
	return offset, linuxerr.EINVAL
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
	l.appendKmsg(facility, level, text)
	return size, nil
}

func (l *KernelLog) appendKmsg(facility, level int, text string) {
	text, newline := strings.CutSuffix(text[:min(len(text), KernelLogRecordMax-1)], "\n")
	l.mu.Lock()
	record := l.newRecordLocked(facility, level)
	record.text = text
	record.unterminated = !newline
	first, next := l.firstSeq, l.nextSeq
	l.appendLocked(record)
	notify := first != l.firstSeq || next != l.nextSeq
	l.mu.Unlock()
	if notify {
		l.queue.Notify(waiter.ReadableEvents | waiter.EventErr | waiter.EventPri)
	}
}

// CloseDevkmsg emits a summary if this open file description dropped writes.
//
// Preconditions: No other caller is using limit.
func (l *KernelLog) CloseDevkmsg(ctx context.Context, limit *KmsgRateLimit) {
	limit.mu.Lock()
	missed := limit.missed
	limit.mu.Unlock()
	if missed == 0 {
		return
	}
	name := "kmsg"
	if t := TaskFromContext(ctx); t != nil {
		name, _, _ = strings.Cut(t.Name(), "\x00")
	}
	l.appendKmsg(0, LogWarning, name+": "+strconv.FormatUint(missed, 10)+" output lines suppressed due to ratelimiting\n")
}
