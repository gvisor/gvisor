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

package devpts

import (
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// vtimeUnit is the 0.1-second step of termios c_cc[VTIME].
const vtimeUnit = 100 * time.Millisecond

// replicaReadEvents lists the waiter events that wake a blocking replica read.
const replicaReadEvents = waiter.ReadableEvents | waiter.EventHUp | waiter.EventErr

// replicaHangupEvents matches Linux hung_up_tty_poll readiness after master close.
const replicaHangupEvents = waiter.ReadableEvents | waiter.WritableEvents | waiter.EventErr | waiter.EventHUp

// rwfAppend is the RWF_APPEND preadv2 flag (uapi/linux/fs.h). Replica reads
// are always non-positional, so the flag has no effect and is accepted and
// ignored.
const rwfAppend = 0x10

// supportedReplicaReadFlags lists the preadv2 flags accepted by replica reads.
const supportedReplicaReadFlags = uint32(linux.RWF_HIPRI | linux.RWF_DSYNC | linux.RWF_SYNC | rwfAppend)

// readinessReplica returns replica poll readiness, reporting hangup events once the master closes.
func (rfd *replicaFileDescription) readinessReplica() waiter.EventMask {
	if rfd.inode.t.hungUp() {
		return replicaHangupEvents
	}
	return rfd.inode.t.ld.replicaReadiness()
}

// writeReplica writes to the terminal output queue or returns EIO after master hangup.
func (rfd *replicaFileDescription) writeReplica(ctx context.Context, src usermem.IOSequence) (int64, error) {
	if rfd.inode.t.hungUp() {
		return 0, linuxerr.EIO
	}
	return rfd.inode.t.ld.outputQueueWrite(ctx, src)
}

// releaseMaster closes the master terminal endpoint and wakes all waiting replica descriptors.
func (mfd *masterFileDescription) releaseMaster(ctx context.Context) {
	mfd.inode.root.masterClose(ctx, mfd.t)
	mfd.t.ld.replicaWaiter.Notify(replicaHangupEvents)
}

// masterSetControllingTTY assigns the replica terminal as the controlling TTY of tg.
func (mfd *masterFileDescription) masterSetControllingTTY(ctx context.Context, tg *kernel.ThreadGroup, steal bool) error {
	return tg.SetControllingTTY(ctx, mfd.t.replicaKTTY, steal, mfd.vfsfd.IsReadable())
}

// masterForegroundProcessGroupID returns the foreground process group ID of the replica session.
func (mfd *masterFileDescription) masterForegroundProcessGroupID(t *kernel.Task) kernel.ProcessGroupID {
	if ttyTG := mfd.t.replicaKTTY.ThreadGroup(); ttyTG != nil {
		if fg, err := ttyTG.ForegroundProcessGroup(mfd.t.replicaKTTY); err == nil && fg != nil {
			return t.PIDNamespace().IDOfProcessGroup(fg)
		}
	}
	return 0
}

// masterSetForegroundProcessGroupID sets the foreground process group ID on the replica terminal.
func (mfd *masterFileDescription) masterSetForegroundProcessGroupID(ctx context.Context, tg *kernel.ThreadGroup, pgid kernel.ProcessGroupID) error {
	return tg.SetForegroundProcessGroupID(ctx, mfd.t.replicaKTTY, pgid)
}

// acquireReplicaRead acquires the per-terminal replica read lock, returning ErrWouldBlock if nonblock is set and the lock is held, or blocking interruptibly via ctx otherwise.
func (rfd *replicaFileDescription) acquireReplicaRead(ctx context.Context, nonblock bool) error {
	ld := rfd.inode.t.ld
	select {
	case <-ld.readMu:
		return nil
	default:
	}
	if nonblock {
		return linuxerr.ErrWouldBlock
	}
	return ctx.Block(ld.readMu)
}

// releaseReplicaRead releases the per-terminal replica read lock.
func (rfd *replicaFileDescription) releaseReplicaRead() {
	rfd.inode.t.ld.readMu <- struct{}{}
}

// readReplica serves a replica read using the active canonical or POSIX VMIN and VTIME mode.
func (rfd *replicaFileDescription) readReplica(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	if opts.Flags&^supportedReplicaReadFlags != 0 {
		return 0, linuxerr.EOPNOTSUPP
	}
	origCount := dst.NumBytes()
	if origCount == 0 {
		return 0, nil
	}

	ld := rfd.inode.t.ld
	statusNonblock := rfd.vfsfd.StatusFlags()&linux.O_NONBLOCK != 0
	// Fresh hangup check before acquireReplicaRead: master close must win
	// over a contended readMu, while in-progress slow reads still return
	// bytes already copied.
	if rfd.inode.t.hungUp() {
		return 0, nil
	}
	if err := rfd.acquireReplicaRead(ctx, statusNonblock); err != nil {
		return 0, err
	}
	defer rfd.releaseReplicaRead()

	// A fresh read after master close returns EOF, even with input queued.
	if rfd.inode.t.hungUp() {
		return 0, nil
	}

	n, canon, vmin, vtime, dstFull, err := ld.readInputOnce(ctx, dst)
	// Input was available but the destination refused it (e.g. a full
	// splice pipe), so report backpressure instead of blocking with
	// caller locks held. This covers all VMIN/VTIME modes, including
	// Case D (VMIN=0/VTIME=0).
	if dstFull {
		return 0, err
	}
	if err != nil {
		if n > 0 {
			return n, nil
		}
		if !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			return 0, err
		}
		// Empty queue (WouldBlock) falls through to canonical / non-canonical handling below.
	}
	if canon {
		if err == nil {
			return n, nil
		}
		if !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			return 0, err
		}
		if rfd.inode.t.hungUp() {
			return 0, nil
		}
		return 0, linuxerr.ErrWouldBlock
	}

	// POSIX non-canonical Case D (VMIN == 0, VTIME == 0) polls without blocking.
	if vmin == 0 && vtime == 0 {
		return n, nil
	}

	target := nonCanonTarget(vmin, origCount)
	if n >= target {
		return n, nil
	}
	if statusNonblock {
		if n > 0 {
			return n, nil
		}
		if rfd.inode.t.hungUp() {
			return 0, nil
		}
		return 0, linuxerr.ErrWouldBlock
	}
	if rfd.inode.t.hungUp() {
		return n, nil
	}

	return rfd.readNonCanonSlow(ctx, dst.DropFirst(int(n)), origCount, n, vmin, vtime)
}

// nonCanonTarget returns the byte count that completes a non-canonical read.
func nonCanonTarget(vmin uint8, reqBytes int64) int64 {
	if vmin == 0 {
		return 1
	}
	return min(int64(vmin), reqBytes, nonCanonMaxBytes)
}

// readNonCanonSlow waits for additional bytes or VTIME expiration in Cases A, B, and C.
//
// vmin and vtime are the minimum fill and interbyte timeout sampled when the
// read started; later termios updates do not affect the in-progress read,
// matching Linux's n_tty_read.
func (rfd *replicaFileDescription) readNonCanonSlow(ctx context.Context, dst usermem.IOSequence, origCount, total int64, vmin, vtime uint8) (int64, error) {
	ld := rfd.inode.t.ld
	haveTimeout := false
	var remaining time.Duration
	if vtime > 0 && (vmin == 0 || total > 0) {
		haveTimeout = true
		remaining = time.Duration(vtime) * vtimeUnit
	}

	w, ch := waiter.NewChannelEntry(replicaReadEvents)
	ld.replicaWaiter.EventRegister(&w)
	defer ld.replicaWaiter.EventUnregister(&w)

	for {
		n, canon, _, _, dstFull, err := ld.readInputOnce(ctx, dst)
		// The locked read reported that the destination refused
		// available input (e.g. a full splice pipe). Report
		// backpressure so the caller releases its locks and applies its
		// own blocking policy instead of waiting here.
		if dstFull {
			if total > 0 {
				return total, nil
			}
			return 0, err
		}
		// A refusal after a copied prefix, or a terminal failure,
		// stops without retrying, while an empty queue falls through.
		if err != nil && (n > 0 || !linuxerr.Equals(linuxerr.ErrWouldBlock, err)) {
			total += n
			if total > 0 {
				return total, nil
			}
			return 0, err
		}
		if n > 0 {
			total += n
			dst = dst.DropFirst(int(n))
			if canon {
				return total, nil
			}
			if vmin == 0 || total >= nonCanonTarget(vmin, origCount) || dst.NumBytes() == 0 {
				return total, nil
			}
			// Case A: restart the interbyte timer after each chunk.
			haveTimeout = true
			remaining = time.Duration(vtime) * vtimeUnit
			continue
		}
		// Master close aborts an active read with EIO when no bytes were
		// copied, like Linux's n_tty_wait_for_input; bytes already copied
		// are still returned, and later fresh reads see EOF.
		if rfd.inode.t.hungUp() {
			if total > 0 {
				return total, nil
			}
			return 0, linuxerr.EIO
		}
		if canon {
			if total > 0 {
				return total, nil
			}
			return 0, linuxerr.ErrWouldBlock
		}
		if vmin == 0 {
			// Case B (VTIME > 0; Case D never reaches the slow path):
			// the overall timer started when the read started.
			if total > 0 {
				return total, nil
			}
			if !haveTimeout {
				haveTimeout = true
				remaining = time.Duration(vtime) * vtimeUnit
			}
		} else if total >= nonCanonTarget(vmin, origCount) {
			return total, nil
		} else if vtime == 0 || total == 0 {
			// Case C, or Case A still waiting for its first byte: no
			// timer runs.
			haveTimeout = false
		} else if !haveTimeout {
			// Case A: start the interbyte timer once the first byte
			// arrives.
			haveTimeout = true
			remaining = time.Duration(vtime) * vtimeUnit
		}
		if haveTimeout && remaining <= 0 {
			return total, nil
		}

		rem, berr := ctx.BlockWithTimeout(ch, haveTimeout, remaining)
		if berr != nil {
			if haveTimeout && !linuxerr.Equals(linuxerr.ErrInterrupted, berr) && (linuxerr.Equals(linuxerr.ETIMEDOUT, berr) || rem == 0) {
				n, _, _, _, dstFull, rerr := ld.readInputOnce(ctx, dst)
				if n > 0 {
					total += n
					return total, nil
				}
				if dstFull {
					if total > 0 {
						return total, nil
					}
					return 0, rerr
				}
				if rerr != nil && !linuxerr.Equals(linuxerr.ErrWouldBlock, rerr) && total == 0 {
					return 0, rerr
				}
				return total, nil
			}
			if total > 0 {
				return total, nil
			}
			if linuxerr.Equals(linuxerr.ErrInterrupted, berr) {
				return 0, berr
			}
			return 0, linuxerr.ErrInterrupted
		}
		remaining = rem
	}
}

// readInputOnce reads the input queue and snapshots ICANON, VMIN, and VTIME together, also reporting dstFull when the destination cannot accept available input.
//
// +checklocksexclude:l.termiosMu
// +checklocksexclude:l.inQueue.mu
// +checklocksexclude:l.outQueue.mu
// +checklocksexclude:l.masterWaiter.mu
// +checklocksexclude:l.replicaWaiter.mu
func (l *lineDiscipline) readInputOnce(ctx context.Context, dst usermem.IOSequence) (int64, bool, uint8, uint8, bool, error) {
	l.termiosMu.RLock()
	n, pushed, notifyEcho, dstFull, err := l.inQueue.read(ctx, dst, l, false /* packet */)
	canon := l.termios.LEnabled(linux.ICANON)
	vmin := l.termios.ControlCharacters[linux.VMIN]
	vtime := l.termios.ControlCharacters[linux.VTIME]
	l.termiosMu.RUnlock()
	if n > 0 {
		if notifyEcho {
			l.masterWaiter.Notify(waiter.ReadableEvents | waiter.WritableEvents)
		} else {
			l.masterWaiter.Notify(waiter.WritableEvents)
		}
		if pushed {
			l.replicaWaiter.Notify(waiter.ReadableEvents)
		}
	}
	if err != nil {
		return n, canon, vmin, vtime, dstFull, err
	}
	if n > 0 {
		return n, canon, vmin, vtime, dstFull, nil
	}
	if notifyEcho {
		l.masterWaiter.Notify(waiter.ReadableEvents)
	}
	if !pushed && canon {
		return 0, canon, vmin, vtime, dstFull, nil
	}
	return 0, canon, vmin, vtime, dstFull, linuxerr.ErrWouldBlock
}
