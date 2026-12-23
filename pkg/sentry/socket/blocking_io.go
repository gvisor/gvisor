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

package socket

import (
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// BlockingIO finishes a blocking transfer, such as a read(2) or a send(2), that
// consists of non-blocking attempts.
type BlockingIO struct {
	// Mask is the events after which another attempt can make progress.
	Mask waiter.EventMask

	// All makes Finish continue after an attempt that succeeds, until the whole
	// buffer is transferred or an attempt transfers nothing, such as at EOF.
	All bool

	// Stop, if set, returns whether to return a partial transfer now, instead of
	// making another attempt. Another attempt would take a pending socket error,
	// which must stay on the socket for the next syscall. The argument is the
	// Waitable that Finish waits on.
	Stop func(w waiter.Waitable) bool

	// Drain makes Finish transfer what is possible without waiting after its
	// wait is interrupted or times out. A socket with fewer queued bytes than
	// SO_RCVLOWAT does not become readable, but a receive returns them.
	Drain bool

	// If HaveDeadline is true, Finish stops waiting at Deadline.
	HaveDeadline bool
	Deadline     ktime.Time
}

// Finish continues a transfer of buf whose first attempt returned n and err. It
// calls attempt with the rest of buf and the number of bytes that are already
// transferred, until the transfer is complete, an attempt fails, or the wait on
// w is interrupted or times out (see Drain). An attempt returns ErrWouldBlock if
// it needs to wait, alone or together with the bytes that it transferred first.
//
// Finish returns the number of bytes transferred, including n, also when it
// returns an error. The error is ErrWouldBlock after a timeout. A socket error
// that arrives between Stop and the next attempt is returned with a partial
// transfer, and the caller can then only drop it.
func (b *BlockingIO) Finish(
	t *kernel.Task,
	w waiter.Waitable,
	buf usermem.IOSequence,
	n int64,
	err error,
	attempt func(buf usermem.IOSequence, done int64) (int64, error),
) (int64, error) {
	done := n
	var ch chan struct{}
	// A defer statement in the loop would allocate.
	var registered *waiter.Entry
	// waitErr is why the wait ended, if it was interrupted or timed out.
	var waitErr error
	defer func() {
		if registered != nil {
			w.EventUnregister(registered)
		}
	}()
	for {
		if err == nil && (!b.All || n == 0 || n >= buf.NumBytes()) {
			return done, nil
		}
		if err != nil && !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			return done, err
		}
		buf = buf.DropFirst64(n)

		if err != nil && ch == nil {
			// w can become ready before the registration, so make another
			// attempt before waiting.
			var e waiter.Entry
			e, ch = waiter.NewChannelEntry(b.Mask)
			if err := w.EventRegister(&e); err != nil {
				return done, err
			}
			registered = &e
		} else if n == 0 {
			// Wait only after an attempt that made no progress. A short transfer
			// does not mean that the next attempt would block, and the wakeup
			// for the bytes just transferred can also be the last one, for
			// example for a FIN that arrived with them.
			if waitErr != nil {
				return done, waitErr
			}
			waitErr = t.BlockWithDeadline(ch, b.HaveDeadline, b.Deadline)
			if linuxerr.Equals(linuxerr.ETIMEDOUT, waitErr) {
				waitErr = linuxerr.ErrWouldBlock
			}
			if waitErr != nil && !b.Drain {
				return done, waitErr
			}
		}
		if done != 0 && b.Stop != nil && b.Stop(w) {
			return done, nil
		}
		n, err = attempt(buf, done)
		done += n
	}
}

// SendEnded returns whether an error or a hangup on w ends sends.
func SendEnded(w waiter.Waitable) bool {
	// Readiness can return events that are not in its argument. For example, TCP
	// endpoints add EventRdHUp when the peer has closed its side, which does not
	// end a send.
	const mask = waiter.EventErr | waiter.EventHUp
	return w.Readiness(mask)&mask != 0
}
