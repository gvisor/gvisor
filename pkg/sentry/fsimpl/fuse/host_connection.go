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

package fuse

import (
	"bytes"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sync"
)

// hostReplySize is the maximum size of a reply. Its payload is large enough for
// each extended attribute and for one page, which is the smallest FUSE_READ
// request.
var hostReplySize = linux.SizeOfFUSEHeaderOut + max(linux.XATTR_SIZE_MAX, uint32(hostarch.PageSize))

var respBufPool = sync.Pool{
	New: func() any {
		// Each reply is one message, and read(2) truncates a message that is
		// longer than the buffer. The additional byte shows that a message is
		// longer than hostReplySize.
		b := make([]byte, hostReplySize+1)
		return &b
	},
}

// hostConnection implements fuseConn for the host FD passthrough path.
// Instead of using the /dev/fuse device within the sandbox, it writes FUSE
// requests to and reads FUSE responses from a host FD. This allows a FUSE
// server running outside the sandbox to serve the filesystem.
//
// Multiple requests can be in flight concurrently. Writes are serialized by
// writeMu, while a background reader goroutine dispatches responses to callers
// via the connection's completions map.
//
// Lock order:
//   - writeMu
//   - connection.mu
type hostConnection struct {
	// conn holds shared FUSE connection state (protocol version, limits, etc).
	conn *connection

	// hostFD is the host file descriptor for the FUSE connection. It is a
	// SOCK_SEQPACKET Unix domain socket.
	hostFD int32

	// readers contains the goroutine that runs readLoop.
	readers sync.WaitGroup

	// writeMu serializes write operations on hostFD.
	writeMu sync.Mutex

	// closed is true once hostFD has been closed by release.
	//
	// +checklocks:writeMu
	closed bool
}

// newHostConnection creates a hostConnection that communicates over hostFD, and
// makes it the transport of conn.
func newHostConnection(conn *connection, hostFD int32) *hostConnection {
	hc := &hostConnection{
		conn:   conn,
		hostFD: hostFD,
	}
	conn.maxRead = min(conn.maxRead, hostReplySize-linux.SizeOfFUSEHeaderOut)
	conn.fuseConn = hc
	conn.hostTransport = true
	return hc
}

// startReader launches the background goroutine that reads responses from the
// host FD and dispatches them to waiting callers. Must be called after the
// FUSE_INIT handshake completes.
func (hc *hostConnection) startReader() {
	hc.readers.Go(hc.readLoop)
}

// parseHostReplyHeader returns the header of the reply in buf, which contains
// one message. If the message is too long, or if the header does not specify its
// size or has an error that is not valid, the returned header is one from
// failedReply. If buf does not contain a header, parseHostReplyHeader returns
// false.
func parseHostReplyHeader(buf []byte) (linux.FUSEHeaderOut, bool) {
	var hdr linux.FUSEHeaderOut
	if len(buf) < int(linux.SizeOfFUSEHeaderOut) {
		log.Warningf("fuse host connection: short read %d bytes, need at least %d", len(buf), linux.SizeOfFUSEHeaderOut)
		return hdr, false
	}
	hdr.UnmarshalUnsafe(buf[:linux.SizeOfFUSEHeaderOut])
	if uint64(hdr.Len) != uint64(len(buf)) || hdr.Len > hostReplySize {
		log.Warningf("fuse host connection: response says %d bytes but read %d, want at most %d", hdr.Len, len(buf), hostReplySize)
		return failedReply(hdr.Unique), true
	}
	if !validReplyError(&hdr) {
		log.Warningf("fuse host connection: response has invalid error %d", hdr.Error)
		return failedReply(hdr.Unique), true
	}
	return hdr, true
}

// failedReply returns the header of a reply that has no payload and reports EIO
// to the caller of the request with the given ID.
func failedReply(unique linux.FUSEOpID) linux.FUSEHeaderOut {
	return linux.FUSEHeaderOut{
		Len:    linux.SizeOfFUSEHeaderOut,
		Error:  -int32(unix.EIO),
		Unique: unique,
	}
}

// readLoop reads FUSE responses from the host FD and dispatches them to the
// corresponding callers via the connection's completions map.
func (hc *hostConnection) readLoop() {
	for {
		bufp := respBufPool.Get().(*[]byte)
		respBuf := *bufp

		n, err := unix.Read(int(hc.hostFD), respBuf)
		if err != nil || n == 0 {
			respBufPool.Put(bufp)
			// No goroutine reads replies from now on, so no request can
			// succeed.
			hc.conn.Abort(context.Background())
			// A request can still wait for space in the socket, because the
			// server can stop its replies without closing the socket.
			if err := unix.Shutdown(int(hc.hostFD), unix.SHUT_RDWR); err != nil {
				log.Warningf("fuse host connection: shutdown failed: %v", err)
			}
			return
		}
		hdr, ok := parseHostReplyHeader(respBuf[:n])
		if !ok {
			respBufPool.Put(bufp)
			continue
		}

		hc.conn.mu.Lock()
		if hdr.Unique&linux.FUSE_INT_REQ_BIT != 0 {
			fut, err := hc.conn.handleInterruptReplyLocked(&hdr, int64(hdr.Len))
			if fut != nil {
				hc.startInterruptLocked(fut)
			}
			hc.conn.mu.Unlock()
			respBufPool.Put(bufp)
			// ENOENT is expected if the interrupted request has been answered
			// or abandoned in the meantime.
			if err != nil && !linuxerr.Equals(linuxerr.ENOENT, err) {
				log.Warningf("fuse host connection: invalid FUSE_INTERRUPT reply for request %d: %v", hdr.Unique&^linux.FUSE_INT_REQ_BIT, err)
			}
			continue
		}
		fut, ok := hc.conn.completions[hdr.Unique]
		if ok {
			if !validReplySize(&hdr, fut.replySize) {
				log.Warningf("fuse host connection: response to request %d has %d bytes and error %d, want a payload of %d to %d bytes", hdr.Unique, hdr.Len, hdr.Error, fut.replySize.min, fut.replySize.max)
				hdr = failedReply(hdr.Unique)
			}
			fut.hdr = &hdr
			// Nothing reads the reply to an async request.
			if !fut.async {
				fut.data = bytes.Clone(respBuf[:hdr.Len])
			}
			hc.conn.releaseLocked(fut)
			close(fut.ch)
		}
		hc.conn.mu.Unlock()
		respBufPool.Put(bufp)
	}
}

// call implements fuseConn.call. It registers a futureResponse, writes the
// request to the host FD, and blocks until the reader goroutine dispatches
// the matching response.
func (hc *hostConnection) call(ctx context.Context, r *Request) (*Response, error) {
	hc.conn.mu.Lock()
	fut, err := hc.conn.registerLocked(ctx, r)
	if err != nil {
		hc.conn.mu.Unlock()
		return nil, err
	}
	// The request is written synchronously below, before we wait for the
	// response, so it can be considered sent for the purposes of interrupts.
	fut.sent = true
	hc.conn.mu.Unlock()

	if err := hc.writeRequest(r); err != nil {
		hc.conn.mu.Lock()
		outstanding := hc.conn.completions[r.id] == fut
		if outstanding {
			hc.conn.releaseLocked(fut)
		}
		hc.conn.mu.Unlock()
		// Otherwise the request has been completed, for example by Abort, and
		// has its own result.
		if outstanding {
			return nil, linuxError(err)
		}
	}

	if fut.async {
		return nil, nil
	}
	return hc.conn.waitForResponse(ctx, r, fut)
}

// interrupt implements fuseConn.interrupt.
//
// +checklocksexclude:hc.conn.mu
func (hc *hostConnection) interrupt(fut *futureResponse) {
	hc.conn.mu.Lock()
	defer hc.conn.mu.Unlock()
	if hc.conn.markInterruptedLocked(fut) {
		hc.startInterruptLocked(fut)
	}
}

// startInterruptLocked starts a goroutine that sends a FUSE_INTERRUPT request
// for fut, if one isn't already pending.
//
// Preconditions: fut has been sent to the server and has not been answered.
//
// +checklocks:hc.conn.mu
func (hc *hostConnection) startInterruptLocked(fut *futureResponse) {
	if r := hc.conn.newInterruptLocked(fut); r != nil {
		go hc.sendInterrupt(fut, r)
	}
}

// sendInterrupt sends r, the pending FUSE_INTERRUPT request for fut.
//
// +checklocksexclude:hc.writeMu
// +checklocksexclude:hc.conn.mu
func (hc *hostConnection) sendInterrupt(fut *futureResponse, r *Request) {
	hc.writeMu.Lock()
	defer hc.writeMu.Unlock()
	// Clear intrReq before the server can reply, because an EAGAIN reply must
	// start another FUSE_INTERRUPT request. That one waits for writeMu.
	hc.conn.mu.Lock()
	fut.intrReq = nil
	hc.conn.mu.Unlock()
	if err := hc.writeRequestLocked(r); err != nil {
		log.Warningf("fuse host connection: failed to send FUSE_INTERRUPT for request %d: %v", fut.unique, err)
	}
}

// release implements fuseConn.release.
//
// +checklocksexclude:hc.conn.mu
// +checklocksexclude:hc.writeMu
func (hc *hostConnection) release(ctx context.Context) {
	hc.conn.DecRef(ctx)
	// Shutdown wakes readLoop and any blocked writer. Close hostFD only after
	// readLoop returns, because another file can reuse the FD number.
	if err := unix.Shutdown(int(hc.hostFD), unix.SHUT_RDWR); err != nil {
		log.Warningf("fuse host connection: shutdown failed: %v", err)
	}
	hc.readers.Wait()
	hc.writeMu.Lock()
	defer hc.writeMu.Unlock()
	if !hc.closed {
		hc.closed = true
		if err := unix.Close(int(hc.hostFD)); err != nil {
			log.Warningf("fuse host connection: close failed: %v", err)
		}
	}
}

// writeRequest writes a FUSE request to the host FD.
//
// +checklocksexclude:hc.writeMu
func (hc *hostConnection) writeRequest(r *Request) error {
	hc.writeMu.Lock()
	defer hc.writeMu.Unlock()
	return hc.writeRequestLocked(r)
}

// writeRequestLocked writes a FUSE request to the host FD.
//
// +checklocks:hc.writeMu
func (hc *hostConnection) writeRequestLocked(r *Request) error {
	if hc.closed {
		return unix.EBADF
	}
	data := r.data
	for len(data) > 0 {
		n, err := unix.Write(int(hc.hostFD), data)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

// InitSend performs the FUSE_INIT handshake synchronously over the host FD.
// After a successful handshake, it starts the background reader goroutine
// for concurrent request processing.
func (hc *hostConnection) InitSend(creds *auth.Credentials, pid uint32, hasSysAdminCap bool) error {
	in := linux.FUSEInitIn{
		Major:        linux.FUSE_KERNEL_VERSION,
		Minor:        linux.FUSE_KERNEL_MINOR_VERSION,
		MaxReadahead: fuseDefaultMaxReadahead,
		// Each request is a single SOCK_SEQPACKET datagram, which
		// writeRequest cannot fragment.
		Flags: fuseDefaultInitFlags &^ fuseDatagramUnsafeInitFlags,
	}

	req := hc.conn.NewRequest(creds, pid, 0, linux.FUSE_INIT, &in)
	req.replySize = initReplySize

	if err := hc.writeRequest(req); err != nil {
		return err
	}

	respBuf := make([]byte, linux.FUSE_MIN_READ_BUFFER)
	n, err := unix.Read(int(hc.hostFD), respBuf)
	if err != nil {
		return err
	}
	hdr, ok := parseHostReplyHeader(respBuf[:n])
	if !ok || hdr.Unique != req.id || !validReplySize(&hdr, req.replySize) {
		return linuxerr.EIO
	}

	res := &Response{
		opcode: linux.FUSE_INIT,
		hdr:    hdr,
		data:   respBuf[:hdr.Len],
	}

	hc.conn.mu.Lock()
	defer hc.conn.mu.Unlock()
	if err := hc.conn.InitRecv(res, hasSysAdminCap); err != nil {
		return err
	}
	// Big writes stay off even if the server echoes the flag unsolicited;
	// the transport cannot carry them.
	hc.conn.bigWrites = false

	hc.startReader()
	return nil
}
