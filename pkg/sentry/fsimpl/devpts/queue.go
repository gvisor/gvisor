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

package devpts

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// waitBufMaxBytes is the maximum size of a wait buffer. It is based on
// TTYB_DEFAULT_MEM_LIMIT.
const waitBufMaxBytes = 131072

// echoMaxBytes is how far echo output may take a queue's wait buffer past
// waitBufMaxBytes. Echo beyond that is dropped, so a master that does not
// read cannot make it grow without bound. Linux likewise keeps at most
// N_TTY_BUF_SIZE bytes of pending echo and discards the rest
// (n_tty.c:__process_echoes()).
const echoMaxBytes = canonMaxBytes

// eofMarker takes the place of the EOF character at the end of a line in
// canonical mode, as __DISABLED_CHAR does in n_tty.c. A complete line that
// ends with it ends with EOF.
const eofMarker = 0

// queue represents one of the input or output queues between a pty master and
// replica. Bytes written to a queue are added to the read buffer until it is
// full, at which point they are written to the wait buffer. Bytes are
// processed (i.e. undergo termios transformations) as they are added to the
// read buffer. The read buffer is readable when its length is nonzero and
// readable is true, or when its length is zero and readable is true (EOF).
//
// +stateify savable
type queue struct {
	mu sync.Mutex `state:"nosave"`

	// readBuf is buffer of data ready to be read when readable is true.
	// This data has been processed.
	//
	// +checklocks:mu
	readBuf []byte

	// waitBuf contains data that can't fit into readBuf. It is put here
	// until it can be loaded into the read buffer. waitBuf contains data
	// that hasn't been processed.
	//
	// +checklocks:mu
	waitBuf [][]byte

	// waitBufLen is the number of bytes in waitBuf.
	//
	// +checklocks:mu
	waitBufLen uint64

	// readable indicates whether the read buffer can be read from.  In
	// canonical mode, there can be an unterminated line in the read buffer,
	// so readable must be checked.
	//
	// +checklocks:mu
	readable bool

	// lineLens holds, in canonical mode, the length of each complete line at
	// the start of readBuf, in order. A line ended by the EOF character ends
	// with eofMarker instead, which read does not return. In canonical
	// mode, readable is true exactly when lineLens is not empty. It
	// corresponds to the line ends Linux marks in n_tty_data.read_flags.
	// Only the input queue uses it.
	//
	// +checklocks:mu
	lineLens []int

	// canonLen is the sum of lineLens: the bytes of readBuf that belong to
	// complete lines. Bytes after them form the line being edited.
	//
	// +checklocks:mu
	canonLen int

	// lnext indicates that the previous input character was VLNEXT, so the
	// next one is taken literally. Only the input queue uses it.
	//
	// +checklocks:mu
	lnext bool

	// transformer processes bytes entering the queue. For example, its
	// transform method might convert '\r' to '\n'.
	//
	// It is immutable after initialization.
	transformer
}

// readReadiness returns whether q is ready to be read from.
//
// +checklocksexclude:q.mu
func (q *queue) readReadiness(t *linux.KernelTermios) waiter.EventMask {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.readBuf) > 0 && q.readable {
		return waiter.ReadableEvents
	}
	return waiter.EventMask(0)
}

// writeReadiness returns whether q is ready to be written to.
//
// +checklocksexclude:q.mu
func (q *queue) writeReadiness(t *linux.KernelTermios) waiter.EventMask {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.waitBufLen < waitBufMaxBytes {
		return waiter.WritableEvents
	}
	return waiter.EventMask(0)
}

// readableSize writes the number of readable bytes to userspace.
//
// +checklocksexclude:q.mu
func (q *queue) readableSize(t *kernel.Task, io usermem.IO, args arch.SyscallArguments) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	size := primitive.Int32(0)
	if len(q.lineLens) > 0 {
		// Canonical mode: only complete lines count, without their EOF
		// markers, as in n_tty.c:inq_canon().
		size = primitive.Int32(q.canonLen)
		end := 0
		for _, n := range q.lineLens {
			end += n
			if q.readBuf[end-1] == eofMarker {
				size--
			}
		}
	} else if q.readable {
		size = primitive.Int32(len(q.readBuf))
	}

	_, err := size.CopyOut(t, args[2].Pointer())
	return err

}

// read reads from q to userspace. It returns:
//   - The number of bytes read
//   - Whether any bytes were processed from the wait buffer.
//   - Whether to notify master readers of possible echo output.
//
// +checklocksread:l.termiosMu
// +checklocksexclude:q.mu
// +checklocksexclude:l.outQueue.mu
func (q *queue) read(ctx context.Context, dst usermem.IOSequence, l *lineDiscipline, packet bool) (int64, bool, bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()

	if !q.readable {
		if l.replicaHungUp() {
			return 0, false, false, linuxerr.EIO
		}
		return 0, false, false, linuxerr.ErrWouldBlock
	}

	// In packet mode, we write a leading data header byte, and this byte
	// should be accounted for in the return value from read.
	var pktHdrLen int
	if packet {
		// Write leading data header byte.
		var err error
		if pktHdrLen, err = dst.CopyOut(ctx, []byte{linux.TIOCPKT_DATA}); err != nil {
			return 0, false, false, err
		}
		dst = dst.DropFirst(pktHdrLen)
	}

	if dst.NumBytes() == 0 {
		return int64(pktHdrLen), false, false, nil
	}
	if dst.NumBytes() > canonMaxBytes {
		dst = dst.TakeFirst(canonMaxBytes)
	}
	// In canonical mode, a read returns at most one line. Once it has
	// returned the last byte of a line ended by EOF, it also consumes the
	// EOF marker, as n_tty.c:canon_copy_from_read_buf() and
	// canon_skip_eof() do.
	var eofLen int
	if len(q.lineLens) > 0 {
		lineLen := q.lineLens[0]
		if q.readBuf[lineLen-1] == eofMarker {
			eofLen = 1
		}
		if dst.NumBytes() > int64(lineLen-eofLen) {
			dst = dst.TakeFirst(lineLen - eofLen)
		}
	}

	n, err := dst.CopyOutFrom(ctx, safemem.ReaderFunc(func(dst safemem.BlockSeq) (uint64, error) {
		// CopyOutFrom invokes this callback synchronously with q.mu held.
		// checklocks does not propagate that lock state into a passed callback.
		src := safemem.BlockSeqOf(safemem.BlockFromSafeSlice(q.readBuf)) // +checklocksignore
		return safemem.CopySeq(dst, src)
	}))
	// CopyOutFrom may copy a prefix of dst and then fail. The bytes copied
	// are consumed and reported; the rest stay queued.
	if n == 0 && err != nil {
		return 0, false, false, err
	}
	consumed := int(n)
	if len(q.lineLens) > 0 {
		if eofLen > 0 && consumed == q.lineLens[0]-eofLen {
			consumed += eofLen
		}
		q.lineLens[0] -= consumed
		q.canonLen -= consumed
		if q.lineLens[0] == 0 {
			q.lineLens = q.lineLens[1:]
		}
	}
	q.readBuf = q.readBuf[consumed:]
	// In canonical mode, the queue stays readable while a complete line is
	// left. Otherwise it is readable while any byte is left.
	if q == &l.inQueue && l.termios.LEnabled(linux.ICANON) {
		q.readable = len(q.lineLens) > 0
	} else {
		q.readable = len(q.readBuf) > 0
	}

	// Move data from the queue's wait buffer to its read buffer.
	nPushed, notifyEcho := q.pushWaitBufLocked(l)

	return int64(n) + int64(pktHdrLen), nPushed > 0, notifyEcho, err
}

// write writes to q from userspace.
//
// The returned boolean indicates whether to notify master readers of possible
// echo output.
//
// +checklocksread:l.termiosMu
// +checklocksexclude:q.mu
// +checklocksexclude:l.outQueue.mu
func (q *queue) write(ctx context.Context, src usermem.IOSequence, l *lineDiscipline) (int64, bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()

	// Copy data into the wait buffer.
	n, err := src.CopyInTo(ctx, safemem.WriterFunc(func(src safemem.BlockSeq) (uint64, error) {
		// CopyInTo invokes this callback synchronously with q.mu held.
		// checklocks does not propagate that lock state into a passed callback.
		copyLen := src.NumBytes()
		// If out of room, return EAGAIN. Echo may have taken the wait
		// buffer past waitBufMaxBytes.
		if q.waitBufLen >= waitBufMaxBytes { // +checklocksignore
			if copyLen > 0 {
				return 0, linuxerr.ErrWouldBlock
			}
			return 0, nil
		}
		room := waitBufMaxBytes - q.waitBufLen // +checklocksignore
		// Cap the size of the wait buffer.
		if copyLen > room {
			copyLen = room
			src = src.TakeFirst64(room)
		}
		buf := make([]byte, copyLen)

		// Copy the data into the wait buffer.
		dst := safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf))
		n, err := safemem.CopySeq(dst, src)
		if err != nil {
			return 0, err
		}
		q.waitBufAppend(buf) // +checklocksignore

		return n, nil
	}))
	if err != nil {
		return 0, false, err
	}

	// Push data from the wait to the read buffer.
	_, notifyEcho := q.pushWaitBufLocked(l)

	return n, notifyEcho, nil
}

// writeEcho writes echo output b to q, unless echo has already taken q's wait
// buffer echoMaxBytes past its limit, in which case b is dropped.
//
// The returned boolean indicates whether to notify master readers of possible
// echo output.
//
// +checklocksread:l.termiosMu
// +checklocksexclude:q.mu
// +checklocksexclude:l.outQueue.mu
func (q *queue) writeEcho(b []byte, l *lineDiscipline) bool {
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.waitBufLen >= waitBufMaxBytes+echoMaxBytes {
		return false
	}
	// Write to the wait buffer.
	q.waitBufAppend(b)
	_, notifyEcho := q.pushWaitBufLocked(l)
	return notifyEcho
}

// pushWaitBufLocked fills the queue's read buffer with data from the wait
// buffer.
//
// The returned boolean indicates whether to notify master readers of possible
// echo output.
//
// q must be one of l's queues. Input processing requires l.outQueue.mu to be
// unlocked for echo; output processing already holds that mutex as q.mu.
// checklocks cannot express the exclusion conditional on which queue q is.
//
// +checklocksread:l.termiosMu
// +checklocks:q.mu
func (q *queue) pushWaitBufLocked(l *lineDiscipline) (int, bool) {
	if q.waitBufLen == 0 {
		return 0, false
	}

	// Move data from the wait to the read buffer.
	var total int
	var i int
	var notifyEcho bool
	for i = 0; i < len(q.waitBuf); i++ {
		n, echo := q.transform(l, q, q.waitBuf[i])
		total += n
		notifyEcho = notifyEcho || echo
		if n != len(q.waitBuf[i]) {
			// The read buffer filled up without consuming the
			// entire buffer.
			q.waitBuf[i] = q.waitBuf[i][n:]
			break
		}
	}

	// Update wait buffer based on consumed data.
	q.waitBuf = q.waitBuf[i:]
	q.waitBufLen -= uint64(total)

	return total, notifyEcho
}

// waitBufAppend appends unprocessed data to the wait buffer.
//
// +checklocks:q.mu
func (q *queue) waitBufAppend(b []byte) {
	if len(b) == 0 {
		return
	}
	q.waitBuf = append(q.waitBuf, b)
	q.waitBufLen += uint64(len(b))
}

// flush discards all pending data in both the read buffer and the wait
// buffer. This implements the TCFLSH ioctl behavior for clearing a
// queue's data, analogous to __tty_perform_flush in Linux.
//
// +checklocksexclude:q.mu
func (q *queue) flush() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.clearReadBufLocked()
	q.waitBuf = nil
	q.waitBufLen = 0
}

// clearReadBufLocked discards the processed input in the read buffer, as
// n_tty.c:reset_buffer_flags() does.
//
// +checklocks:q.mu
func (q *queue) clearReadBufLocked() {
	q.readBuf = nil
	q.readable = false
	q.lineLens = nil
	q.canonLen = 0
	q.lnext = false
}
