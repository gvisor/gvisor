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
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"testing/synctest"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/state"
)

// closeFD closes fd and reports a failure.
func closeFD(t *testing.T, fd int) {
	t.Helper()
	if err := unix.Close(fd); err != nil {
		t.Errorf("Close(%d): %v", fd, err)
	}
}

// newTestHostConnectionPair creates a hostConnection backed by a socketpair,
// and returns it with the FD of the server. The caller must release the
// connection. The FD stays open until the end of the test.
func newTestHostConnectionPair(t *testing.T, maxRead uint32) (*hostConnection, int) {
	t.Helper()

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		t.Fatalf("Socketpair: %v", err)
	}
	t.Cleanup(func() { closeFD(t, fds[1]) })

	conn := newFUSEConnectionOpts(&filesystemOptions{
		maxActiveRequests: maxActiveRequestsDefault,
		maxRead:           maxRead,
	})
	return newHostConnection(conn, int32(fds[0])), fds[1]
}

// newTestHostConnection returns a hostConnection that is initialized and has a
// reader goroutine, and the FD of the server. Both are released at the end of
// the test.
func newTestHostConnection(t *testing.T) (*hostConnection, int) {
	t.Helper()

	hc, serverFD := newTestHostConnectionPair(t, 4096)
	conn := hc.conn
	conn.setInitialized()
	conn.mu.Lock()
	conn.connInitSuccess = true
	conn.maxWrite = 4096
	conn.mu.Unlock()

	hc.startReader()
	t.Cleanup(func() {
		// t.Context() is canceled before cleanup functions run.
		hc.release(context.Background())
	})
	return hc, serverFD
}

// startEchoServer starts a server that echoes the payload of each request.
func startEchoServer(t *testing.T, serverFD int) {
	t.Helper()
	startSocketServer(t, serverFD, func(hdr linux.FUSEHeaderIn, payload []byte) error {
		out := linux.FUSEHeaderOut{
			Len:    linux.SizeOfFUSEHeaderOut + uint32(len(payload)),
			Unique: hdr.Unique,
		}
		return sendSocketReply(serverFD, out, payload)
	})
}

func TestHostConnectionCall(t *testing.T) {
	s := setup(t)
	hc, serverFD := newTestHostConnection(t)
	startEchoServer(t, serverFD)
	if err := echoCall(s.Ctx, hc.conn, auth.CredentialsFromContext(s.Ctx), 1); err != nil {
		t.Fatal(err)
	}
}

func TestHostConnectionInit(t *testing.T) {
	s := setup(t)

	hc, serverFD := newTestHostConnectionPair(t, 4096)
	defer hc.release(s.Ctx)

	const testMaxWrite uint32 = 65536

	startSocketServer(t, serverFD, func(hdr linux.FUSEHeaderIn, _ []byte) error {
		if hdr.Opcode != linux.FUSE_INIT {
			return fmt.Errorf("got opcode %d, want FUSE_INIT", hdr.Opcode)
		}
		initOut := linux.FUSEInitOut{
			Major:    linux.FUSE_KERNEL_VERSION,
			Minor:    linux.FUSE_KERNEL_MINOR_VERSION,
			MaxWrite: testMaxWrite,
		}
		payload := make([]byte, initOut.SizeBytes())
		initOut.MarshalUnsafe(payload)
		out := linux.FUSEHeaderOut{
			Len:    linux.SizeOfFUSEHeaderOut + uint32(len(payload)),
			Unique: hdr.Unique,
		}
		return sendSocketReply(serverFD, out, payload)
	})

	creds := auth.CredentialsFromContext(s.Ctx)
	if err := hc.InitSend(creds, 1, true); err != nil {
		t.Fatalf("InitSend: %v", err)
	}

	conn := hc.conn
	if !conn.isInitialized() {
		t.Fatal("connection not initialized after InitSend")
	}

	conn.mu.Lock()
	if !conn.connInitSuccess {
		t.Error("connInitSuccess not set")
	}
	if conn.maxWrite < fuseMinMaxWrite {
		t.Errorf("maxWrite = %d, want >= %d", conn.maxWrite, fuseMinMaxWrite)
	}
	conn.mu.Unlock()

	waitReader(t, hc, serverFD)
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if conn.connected {
		t.Error("InitSend did not start the reader, which aborts the connection when the server stops")
	}
}

func TestHostConnectionCallAsync(t *testing.T) {
	s := setup(t)

	hc, serverFD := newTestHostConnection(t)

	creds := auth.CredentialsFromContext(s.Ctx)
	asyncPayload := primitive.Uint32(99)
	asyncReq := hc.conn.NewRequest(creds, 1, 1, echoTestOpcode, &asyncPayload, sizeOf(&asyncPayload))

	if err := hc.conn.CallAsync(newInterruptedContext(), asyncReq); err != nil {
		t.Fatalf("CallAsync: %v", err)
	}
	if got := readRequestHeader(t, serverFD, unix.MSG_DONTWAIT).Unique; got != asyncReq.id {
		t.Errorf("got request %d, want %d", got, asyncReq.id)
	}
	payload := make([]byte, asyncPayload.SizeBytes())
	writeReply(t, serverFD, linux.FUSEHeaderOut{
		Len:    linux.SizeOfFUSEHeaderOut + uint32(len(payload)),
		Unique: asyncReq.id,
	}, payload)

	startEchoServer(t, serverFD)
	// Make a subsequent sync Call to verify no stale data in the FD.
	if err := echoCall(s.Ctx, hc.conn, creds, 2); err != nil {
		t.Fatalf("after CallAsync: %v", err)
	}
	checkActiveRequests(t, hc.conn, 0)
}

func TestHostConnectionConcurrent(t *testing.T) {
	s := setup(t)
	hc, serverFD := newTestHostConnection(t)
	startEchoServer(t, serverFD)

	creds := auth.CredentialsFromContext(s.Ctx)
	var clients []<-chan struct{}
	for i := range 10 {
		ctx := newBlockContext(s)
		clients = append(clients, startGoroutine(t, ctx.interrupt, func() {
			if err := echoCall(ctx, hc.conn, creds, uint32(i)); err != nil {
				t.Errorf("client %d: %v", i, err)
			}
		}))
	}
	for _, done := range clients {
		<-done
	}
	checkActiveRequests(t, hc.conn, 0)
}

func TestHostConnectionNotConnected(t *testing.T) {
	s := setup(t)

	hc, _ := newTestHostConnection(t)

	// Disconnect the connection.
	hc.conn.mu.Lock()
	hc.conn.connected = false
	hc.conn.mu.Unlock()

	creds := auth.CredentialsFromContext(s.Ctx)
	testObj := primitive.Uint32(0)
	req := hc.conn.NewRequest(creds, 1, 1, echoTestOpcode, &testObj, sizeRange{})

	_, err := hc.conn.Call(newInterruptedContext(), req)
	if !linuxerr.Equals(linuxerr.ENOTCONN, err) {
		t.Fatalf("expected ENOTCONN, got %v", err)
	}
}

// TestHostConnectionRelease verifies that no goroutine uses the FD number after
// release, because another file can have it: release waits for the reader, and
// later requests are not written.
func TestHostConnectionRelease(t *testing.T) {
	s := setup(t)

	hc, serverFD := newTestHostConnectionPair(t, 4096)
	hc.startReader()

	// Keep a reference, so that release does not abort the request. The reader
	// aborts it before it returns.
	hc.conn.IncRef()
	defer hc.conn.DecRef(s.Ctx)
	_, fut := registerOutstandingRequest(hc.conn, auth.CredentialsFromContext(s.Ctx))

	hc.release(s.Ctx)
	select {
	case <-fut.ch:
	default:
		t.Error("release returned before the reader goroutine")
	}

	// The old FD number is closed, so a write to it always fails with EBADF. Use
	// an open one, as if another file had the number now.
	hc.hostFD = int32(serverFD)
	if err := hc.writeRequest(newTestRequest(hc.conn, echoTestOpcode)); err != unix.EBADF {
		t.Errorf("writeRequest after release: got error %v, want %v", err, unix.EBADF)
	}
}

// TestHostConnectionReleaseWaitsForReader verifies that release does not close
// the FD before the reader has returned. Otherwise the reader could use another
// file that gets the same FD number.
func TestHostConnectionReleaseWaitsForReader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hc, _ := newTestHostConnectionPair(t, 4096)
		// This stands in for a reader that has not returned yet.
		hc.readers.Add(1)
		defer hc.readers.Done()

		go hc.release(context.Background())
		synctest.Wait()
		if _, err := unix.FcntlInt(uintptr(hc.hostFD), unix.F_GETFD, 0); err != nil {
			t.Errorf("F_GETFD while the reader runs: %v", err)
		}
	})
}

// writeReply is like sendSocketReply, but ends the test if it fails. Only the
// goroutine of the test can call it.
func writeReply(t *testing.T, serverFD int, hdr linux.FUSEHeaderOut, payload []byte) {
	t.Helper()
	if err := sendSocketReply(serverFD, hdr, payload); err != nil {
		t.Fatalf("server: %v", err)
	}
}

// nextDevMinor returns the device minor number that the next mount gets.
func nextDevMinor(t *testing.T, vfsObj *vfs.VirtualFilesystem) uint32 {
	t.Helper()
	minor, err := vfsObj.GetAnonBlockDevMinor()
	if err != nil {
		t.Fatalf("GetAnonBlockDevMinor: %v", err)
	}
	vfsObj.PutAnonBlockDevMinor(minor)
	return minor
}

// invalidReplyLengths returns header lengths that do not agree with a reply
// that has a payload of payloadLen bytes.
func invalidReplyLengths(payloadLen int) []uint32 {
	return []uint32{
		0,
		linux.SizeOfFUSEHeaderOut - 1,
		linux.SizeOfFUSEHeaderOut,
		linux.SizeOfFUSEHeaderOut + uint32(payloadLen) - 1,
		linux.SizeOfFUSEHeaderOut + uint32(payloadLen) + 1,
		1 << 30,
		math.MaxUint32,
	}
}

// TestHostConnectionWriteFails verifies that a request that can't be written
// fails, and that it does not stay active.
func TestHostConnectionWriteFails(t *testing.T) {
	s := setup(t)

	hc, _ := newTestHostConnection(t)
	if err := unix.SetsockoptInt(int(hc.hostFD), unix.SOL_SOCKET, unix.SO_SNDBUF, 4096); err != nil {
		t.Fatalf("SetsockoptInt: %v", err)
	}
	payload := primitive.ByteSlice(make([]byte, 64*1024))
	req := hc.conn.NewRequest(auth.CredentialsFromContext(s.Ctx), 1, 1, echoTestOpcode, &payload, sizeRange{})
	if err := hc.conn.CallAsync(newInterruptedContext(), req); !linuxerr.Equals(linuxerr.EMSGSIZE, err) {
		t.Errorf("CallAsync: got error %v, want %v", err, linuxerr.EMSGSIZE)
	}
	checkActiveRequests(t, hc.conn, 0)
}

// TestHostConnectionInvalidReply verifies that a reply fails the request if its
// error is not a negated error number, or if it has a payload that the request
// does not allow.
func TestHostConnectionInvalidReply(t *testing.T) {
	s := setup(t)

	for _, tc := range []struct {
		errno      int32
		payloadLen int
	}{
		{errno: 1},
		{errno: math.MaxInt32},
		{errno: -512},
		{errno: math.MinInt32},
		{errno: 0, payloadLen: 1},
		{errno: -int32(unix.EPERM), payloadLen: 1},
	} {
		t.Run(fmt.Sprintf("error %d payload %d", tc.errno, tc.payloadLen), func(t *testing.T) {
			hc, serverFD := newTestHostConnection(t)
			id, fut := registerOutstandingRequest(hc.conn, auth.CredentialsFromContext(s.Ctx))
			hdr := linux.FUSEHeaderOut{
				Len:    linux.SizeOfFUSEHeaderOut + uint32(tc.payloadLen),
				Error:  tc.errno,
				Unique: id,
			}
			writeReply(t, serverFD, hdr, make([]byte, tc.payloadLen))
			// The request succeeds if the reader drops the invalid reply.
			writeReply(t, serverFD, linux.FUSEHeaderOut{Len: linux.SizeOfFUSEHeaderOut, Unique: id}, nil)
			waitReader(t, hc, serverFD)
			checkCompleted(t, fut)
			if err := fut.getResponse().Error(); !linuxerr.Equals(linuxerr.EIO, err) {
				t.Errorf("got reply error %v, want %v", err, linuxerr.EIO)
			}
		})
	}
}

// TestHostConnectionMaxActiveRequests verifies that a request is not sent while
// the connection has the maximum number of active requests.
func TestHostConnectionMaxActiveRequests(t *testing.T) {
	s := setup(t)
	creds := auth.CredentialsFromContext(s.Ctx)

	hc, serverFD := newTestHostConnection(t)
	hc.conn.maxActiveRequests = 1
	id, _ := registerOutstandingRequest(hc.conn, creds)

	var arg primitive.Uint32
	blocked := hc.conn.NewRequest(creds, 1, 1, echoTestOpcode, &arg, sizeRange{})
	blocked.async = true
	forced := hc.conn.NewRequest(creds, 1, 1, echoTestOpcode, &arg, sizeRange{})
	forced.force = true
	call := startCall(t, s, hc.conn, blocked)
	call.waitBlocked(t)

	if err := hc.conn.CallAsync(newInterruptedContext(), forced); err != nil {
		t.Fatalf("CallAsync of a forced request: %v", err)
	}
	if got := readRequestHeader(t, serverFD, unix.MSG_DONTWAIT).Unique; got != forced.id {
		t.Errorf("got request %d, want forced request %d", got, forced.id)
	}
	for _, unique := range []linux.FUSEOpID{id, forced.id} {
		writeReply(t, serverFD, linux.FUSEHeaderOut{Len: linux.SizeOfFUSEHeaderOut, Unique: unique}, nil)
	}
	if res := <-call.result; res.err != nil {
		t.Fatalf("Call: %v", res.err)
	}
	if got := readRequestHeader(t, serverFD, unix.MSG_DONTWAIT).Unique; got != blocked.id {
		t.Errorf("got request %d, want %d", got, blocked.id)
	}
}

func TestHostConnectionInvalidReplyLength(t *testing.T) {
	s := setup(t)

	type testCase struct {
		hdrLen     uint32
		payloadLen int
	}
	const payloadLen = 4
	// These replies are longer than hostReplySize. The second one also does not
	// fit in the buffer of the reader, which then has as many bytes as the header
	// specifies.
	maxPayloadLen := int(hostReplySize - linux.SizeOfFUSEHeaderOut)
	tests := []testCase{
		{hdrLen: hostReplySize, payloadLen: maxPayloadLen + 1},
		{hdrLen: hostReplySize + 1, payloadLen: maxPayloadLen + 2},
	}
	for _, hdrLen := range invalidReplyLengths(payloadLen) {
		tests = append(tests, testCase{hdrLen: hdrLen, payloadLen: payloadLen})
	}
	for _, tc := range tests {
		t.Run(fmt.Sprintf("length %d payload %d", tc.hdrLen, tc.payloadLen), func(t *testing.T) {
			hc, serverFD := newTestHostConnection(t)
			var arg primitive.Uint32
			req := hc.conn.NewRequest(auth.CredentialsFromContext(s.Ctx), 1, 1, echoTestOpcode, &arg, sizeRange{max: uint32(tc.payloadLen)})
			startSocketServer(t, serverFD, func(hdr linux.FUSEHeaderIn, _ []byte) error {
				// A message without a header does not end the connection.
				if _, err := unix.Write(serverFD, []byte{0}); err != nil {
					return fmt.Errorf("write: %w", err)
				}
				return sendSocketReply(serverFD, linux.FUSEHeaderOut{Len: tc.hdrLen, Unique: hdr.Unique}, make([]byte, tc.payloadLen))
			})

			resp, err := hc.conn.Call(s.Ctx, req)
			if err != nil {
				t.Fatalf("Call: %v", err)
			}
			if err := resp.Error(); !linuxerr.Equals(linuxerr.EIO, err) {
				t.Errorf("got reply error %v, want %v", err, linuxerr.EIO)
			}
			if got := resp.DataLen(); got != 0 {
				t.Errorf("got a payload of %d bytes, want none", got)
			}
		})
	}
}

// TestHostConnectionServerStops verifies that requests fail after the server
// stops sending replies, also if it still accepts requests.
func TestHostConnectionServerStops(t *testing.T) {
	s := setup(t)
	creds := auth.CredentialsFromContext(s.Ctx)

	hc, serverFD := newTestHostConnection(t)
	_, fut := registerOutstandingRequest(hc.conn, creds)
	waitReader(t, hc, serverFD)
	checkCompleted(t, fut)
	if got, want := fut.hdr.Error, -int32(unix.ECONNABORTED); got != want {
		t.Errorf("got error %d for the outstanding request, want %d", got, want)
	}

	var arg primitive.Uint32
	if _, err := hc.conn.Call(newInterruptedContext(), hc.conn.NewRequest(creds, 1, 1, echoTestOpcode, &arg, sizeRange{})); !linuxerr.Equals(linuxerr.ENOTCONN, err) {
		t.Errorf("Call: got error %v, want %v", err, linuxerr.ENOTCONN)
	}
}

// TestHostConnectionServerStopsBlockedWrite verifies that a request that waits
// for space in the socket fails after the server stops sending replies, also if
// the server keeps its socket open and does not read requests.
func TestHostConnectionServerStopsBlockedWrite(t *testing.T) {
	s := setup(t)

	hc, serverFD := newTestHostConnection(t)
	for {
		err := unix.Sendto(int(hc.hostFD), []byte{0}, unix.MSG_DONTWAIT, nil)
		if err == unix.EAGAIN {
			break
		}
		if err != nil {
			t.Fatalf("Sendto: %v", err)
		}
	}

	var arg primitive.Uint32
	req := hc.conn.NewRequest(auth.CredentialsFromContext(s.Ctx), 1, 1, echoTestOpcode, &arg, sizeRange{})
	call := startCall(t, s, hc.conn, req)
	// An interrupt does not end a write.
	t.Cleanup(func() { shutdownSocket(t, serverFD) })
	// Once the request is registered, Call writes it to the full socket.
	for registered := false; !registered; runtime.Gosched() {
		select {
		case res := <-call.result:
			t.Fatalf("Call returned %v, want it to block", res.err)
		default:
		}
		hc.conn.mu.Lock()
		_, registered = hc.conn.completions[req.id]
		hc.conn.mu.Unlock()
	}
	waitReader(t, hc, serverFD)
	if err := unix.Sendto(int(hc.hostFD), []byte{0}, unix.MSG_DONTWAIT, nil); err != unix.EPIPE {
		t.Fatalf("Sendto after the server stopped: got error %v, want %v", err, unix.EPIPE)
	}
	res := <-call.result
	if res.err != nil {
		t.Fatalf("Call: %v", res.err)
	}
	if err := res.resp.Error(); !linuxerr.Equals(linuxerr.ECONNABORTED, err) {
		t.Errorf("got reply error %v, want %v", err, linuxerr.ECONNABORTED)
	}
}

// waitReader ends the replies of the server, and waits until the reader has
// handled those that were sent.
func waitReader(t *testing.T, hc *hostConnection, serverFD int) {
	t.Helper()
	if err := unix.Shutdown(serverFD, unix.SHUT_WR); err != nil {
		t.Fatalf("server Shutdown: %v", err)
	}
	hc.readers.Wait()
}

// readRequestHeader returns the header of the next request in serverFD. Only the
// goroutine of the test can call it. With unix.MSG_DONTWAIT in flags, it fails
// if no request has been sent.
func readRequestHeader(t *testing.T, serverFD, flags int) linux.FUSEHeaderIn {
	t.Helper()
	hdr, _, err := readSocketRequest(serverFD, flags)
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	return hdr
}

// TestHostConnectionInterrupt verifies that an interrupt sends a FUSE_INTERRUPT
// request.
func TestHostConnectionInterrupt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hc, serverFD := newTestHostConnectionPair(t, 4096)
		defer hc.release(context.Background())
		id, fut := registerOutstandingRequest(hc.conn, auth.NewAnonymousCredentials())

		hc.interrupt(fut)
		// Wait for the goroutine that sends the request.
		synctest.Wait()
		hdr := readRequestHeader(t, serverFD, unix.MSG_DONTWAIT)
		if want := id | linux.FUSE_INT_REQ_BIT; hdr.Opcode != linux.FUSE_INTERRUPT || hdr.Unique != want {
			t.Errorf("got opcode %d and ID %d, want FUSE_INTERRUPT and %d", hdr.Opcode, hdr.Unique, want)
		}
	})
}

// TestHostConnectionPendingInterrupt verifies that a request has at most one
// pending FUSE_INTERRUPT request, and that an EAGAIN reply to one that the
// server received sends another.
func TestHostConnectionPendingInterrupt(t *testing.T) {
	s := setup(t)
	creds := auth.CredentialsFromContext(s.Ctx)

	hc, serverFD := newTestHostConnection(t)
	id, fut := registerOutstandingRequest(hc.conn, creds)
	intrID := id | linux.FUSE_INT_REQ_BIT
	eagain := linux.FUSEHeaderOut{
		Len:    linux.SizeOfFUSEHeaderOut,
		Error:  -int32(unix.EAGAIN),
		Unique: intrID,
	}
	// checkPending calls f while no FUSE_INTERRUPT request can be sent, and
	// checks that one is pending after the reader has handled the replies of f.
	checkPending := func(f func()) {
		t.Helper()
		otherID, otherFut := registerOutstandingRequest(hc.conn, creds)
		pending := func() bool {
			hc.conn.mu.Lock()
			defer hc.conn.mu.Unlock()
			return fut.intrReq != nil
		}
		if pending() {
			t.Fatal("a FUSE_INTERRUPT request is still pending")
		}
		hc.writeMu.Lock()
		// The release of hc needs writeMu, also if this function ends the test.
		defer hc.writeMu.Unlock()
		f()
		// The reader handles replies in order, so this one is the last.
		writeReply(t, serverFD, linux.FUSEHeaderOut{Len: linux.SizeOfFUSEHeaderOut, Unique: otherID}, nil)
		<-otherFut.ch
		if !pending() {
			t.Fatal("no FUSE_INTERRUPT request is pending")
		}
	}

	checkPending(func() {
		hc.interrupt(fut)
		for range 100 {
			writeReply(t, serverFD, eagain, nil)
		}
	})
	if got := readRequestHeader(t, serverFD, 0).Unique; got != intrID {
		t.Fatalf("got request %d, want FUSE_INTERRUPT request %d", got, intrID)
	}
	var arg primitive.Uint32
	next := hc.conn.NewRequest(creds, 1, 1, echoTestOpcode, &arg, sizeRange{})
	if err := hc.conn.CallAsync(newInterruptedContext(), next); err != nil {
		t.Fatalf("CallAsync: %v", err)
	}
	if got := readRequestHeader(t, serverFD, unix.MSG_DONTWAIT).Unique; got != next.id {
		t.Fatalf("got request %d after the FUSE_INTERRUPT request, want %d", got, next.id)
	}

	checkPending(func() { writeReply(t, serverFD, eagain, nil) })
	if got := readRequestHeader(t, serverFD, 0).Unique; got != intrID {
		t.Errorf("got request %d after EAGAIN, want FUSE_INTERRUPT request %d", got, intrID)
	}
}

// TestHostFDMountFailure verifies that a mount that fails releases its
// resources and does not stop the sandbox.
func TestHostFDMountFailure(t *testing.T) {
	s := setup(t)
	k := kernel.KernelFromContext(s.Ctx)
	tc := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
	task, err := testutil.CreateTask(s.Ctx, "fuse-client", tc, s.MntNs, s.Root, s.Root)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	socketpair := func(sockType int) func(t *testing.T) [2]int {
		return func(t *testing.T) [2]int {
			fds, err := unix.Socketpair(unix.AF_UNIX, sockType, 0)
			if err != nil {
				t.Fatalf("Socketpair: %v", err)
			}
			return fds
		}
	}
	// After noReply, serveSocket still sends an error. A mount that accepts the
	// socket then fails with that error instead of waiting forever.
	noReply := func(int, linux.FUSEOpID) error { return nil }
	type testCase struct {
		name string
		fds  func(t *testing.T) [2]int
		// serve replies to FUSE_INIT. It is nil if fds is not a socket.
		serve func(serverFD int, id linux.FUSEOpID) error
		want  *errors.Error
	}
	tests := []testCase{
		{name: "stream socket", fds: socketpair(unix.SOCK_STREAM), serve: noReply, want: linuxerr.EINVAL},
		{name: "datagram socket", fds: socketpair(unix.SOCK_DGRAM), serve: noReply, want: linuxerr.EINVAL},
		{
			name: "pipe",
			fds: func(t *testing.T) (fds [2]int) {
				if err := unix.Pipe(fds[:]); err != nil {
					t.Fatalf("Pipe: %v", err)
				}
				return fds
			},
			want: linuxerr.EINVAL,
		},
		{
			name: "short reply",
			fds:  socketpair(unix.SOCK_SEQPACKET),
			serve: func(serverFD int, _ linux.FUSEOpID) error {
				if _, err := unix.Write(serverFD, []byte{0}); err != nil {
					return fmt.Errorf("write: %w", err)
				}
				return nil
			},
			want: linuxerr.EIO,
		},
		{
			name: "reply to another request",
			fds:  socketpair(unix.SOCK_SEQPACKET),
			serve: func(serverFD int, id linux.FUSEOpID) error {
				size := (*linux.FUSEInitOut)(nil).SizeBytes()
				hdr := linux.FUSEHeaderOut{Len: linux.SizeOfFUSEHeaderOut + uint32(size), Unique: id + 1}
				return sendSocketReply(serverFD, hdr, make([]byte, size))
			},
			want: linuxerr.EIO,
		},
		{
			name: "error reply",
			fds:  socketpair(unix.SOCK_SEQPACKET),
			serve: func(serverFD int, id linux.FUSEOpID) error {
				hdr := linux.FUSEHeaderOut{Len: linux.SizeOfFUSEHeaderOut, Error: -int32(unix.EPERM), Unique: id}
				return sendSocketReply(serverFD, hdr, nil)
			},
			want: linuxerr.EPERM,
		},
	}
	for _, size := range []uint32{initReplySize.min - 1, initReplySize.max + 1} {
		tests = append(tests, testCase{
			name: fmt.Sprintf("payload size %d", size),
			fds:  socketpair(unix.SOCK_SEQPACKET),
			serve: func(serverFD int, id linux.FUSEOpID) error {
				hdr := linux.FUSEHeaderOut{Len: linux.SizeOfFUSEHeaderOut + size, Unique: id}
				return sendSocketReply(serverFD, hdr, make([]byte, size))
			},
			want: linuxerr.EIO,
		})
	}
	payload := make([]byte, (*linux.FUSEInitOut)(nil).SizeBytes())
	for _, hdrLen := range invalidReplyLengths(len(payload)) {
		tests = append(tests, testCase{
			name: fmt.Sprintf("reply length %d", hdrLen),
			fds:  socketpair(unix.SOCK_SEQPACKET),
			serve: func(serverFD int, id linux.FUSEOpID) error {
				return sendSocketReply(serverFD, linux.FUSEHeaderOut{Len: hdrLen, Unique: id}, payload)
			},
			want: linuxerr.EIO,
		})
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fds := test.fds(t)
			t.Cleanup(func() { closeFD(t, fds[0]) })
			t.Cleanup(func() { closeFD(t, fds[1]) })

			minor := nextDevMinor(t, s.VFS)
			openFDs := countFDs(t, fds[0])
			if test.serve != nil {
				startSocketServer(t, fds[1], func(hdr linux.FUSEHeaderIn, _ []byte) error {
					return test.serve(fds[1], hdr.Unique)
				})
			}

			opts := &filesystemOptions{maxActiveRequests: maxActiveRequestsDefault, maxRead: 4096}
			fs, root, err := FilesystemType{}.getFilesystemHostFD(s.Ctx, s.VFS, auth.CredentialsFromContext(s.Ctx), task, int32(fds[0]), opts)
			if err == nil {
				root.DecRef(s.Ctx)
				fs.DecRef(s.Ctx)
			}
			if !linuxerr.Equals(test.want, err) {
				t.Errorf("getFilesystemHostFD: got error %v, want %v", err, test.want)
			}
			if got := countFDs(t, fds[0]); got != openFDs {
				t.Errorf("got %d FDs for the host file after the failure, want %d", got, openFDs)
			}
			if got := nextDevMinor(t, s.VFS); got != minor {
				t.Errorf("got next device minor number %d after the failure, want %d", got, minor)
			}
			// EINVAL means that the mount did not use the FD. Otherwise it ends the
			// connection, although fds[0] is still open.
			if test.want != linuxerr.EINVAL {
				if err := unix.Sendto(fds[0], []byte{0}, unix.MSG_DONTWAIT, nil); err != unix.EPIPE {
					t.Errorf("Sendto after the failure: got error %v, want %v", err, unix.EPIPE)
				}
			}
		})
	}
}

// TestMountInvalidOptions verifies that a mount with invalid options does not
// use up a device minor number.
func TestMountInvalidOptions(t *testing.T) {
	s := setup(t)

	minor := nextDevMinor(t, s.VFS)
	_, _, err := FilesystemType{}.GetFilesystem(s.Ctx, s.VFS, auth.CredentialsFromContext(s.Ctx), "", vfs.GetFilesystemOptions{})
	if !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("GetFilesystem: got error %v, want %v", err, linuxerr.EINVAL)
	}
	if got := nextDevMinor(t, s.VFS); got != minor {
		t.Errorf("got next device minor number %d after the failure, want %d", got, minor)
	}
}

// countFDs returns the number of FDs in this process that refer to the same
// file as fd.
func countFDs(t *testing.T, fd int) int {
	t.Helper()
	const fdDir = "/proc/self/fd"
	want, err := os.Readlink(filepath.Join(fdDir, strconv.Itoa(fd)))
	if err != nil {
		t.Fatalf("Readlink: %v", err)
	}
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	count := 0
	for _, entry := range entries {
		// The FD that ReadDir used is closed, so an error is expected.
		if got, err := os.Readlink(filepath.Join(fdDir, entry.Name())); err == nil && got == want {
			count++
		}
	}
	return count
}

// registerOutstandingRequest registers a request on conn as if it had been
// written to the server, and returns its ID and future response.
func registerOutstandingRequest(conn *connection, creds *auth.Credentials) (linux.FUSEOpID, *futureResponse) {
	payload := primitive.Uint32(0)
	req := conn.NewRequest(creds, 1, 1, echoTestOpcode, &payload, sizeRange{})
	fut := newFutureResponse(req)
	fut.sent = true
	conn.mu.Lock()
	defer conn.mu.Unlock()
	conn.completions[req.id] = fut
	conn.numActiveRequests++
	return req.id, fut
}

// A connection to a FUSE server outside the sandbox can't be checkpointed, so
// it is aborted before it is saved: outstanding requests fail, and new
// requests fail with ENOTCONN, both before and after restore.
func TestHostConnectionAbortedOnSave(t *testing.T) {
	s := setup(t)
	creds := auth.CredentialsFromContext(s.Ctx)

	hc, serverFD := newTestHostConnection(t)
	conn := hc.conn
	id1, fut1 := registerOutstandingRequest(conn, creds)
	id2, fut2 := registerOutstandingRequest(conn, creds)

	fs := &filesystem{conn: conn}
	if err := fs.PrepareSave(s.Ctx, vfs.PrepareSaveOptions{}); err != nil {
		t.Fatalf("PrepareSave: %v", err)
	}
	for id, fut := range map[linux.FUSEOpID]*futureResponse{id1: fut1, id2: fut2} {
		select {
		case <-fut.ch:
		default:
			t.Fatalf("request %d not completed by PrepareSave", id)
		}
		if fut.hdr == nil || fut.hdr.Error != -int32(unix.ECONNABORTED) {
			t.Errorf("request %d reply header = %+v, want error ECONNABORTED", id, fut.hdr)
		}
	}
	conn.mu.Lock()
	if n := len(conn.completions); n != 0 || conn.numActiveRequests != 0 {
		t.Errorf("after PrepareSave: %d requests outstanding, numActiveRequests = %d; want 0, 0", n, conn.numActiveRequests)
	}
	conn.mu.Unlock()

	// A late reply from the server is discarded by the reader goroutine.
	hdr := linux.FUSEHeaderOut{Len: linux.SizeOfFUSEHeaderOut, Unique: id1}
	buf := make([]byte, hdr.SizeBytes())
	hdr.MarshalUnsafe(buf)
	if _, err := unix.Write(serverFD, buf); err != nil {
		t.Fatalf("server Write: %v", err)
	}

	var saved bytes.Buffer
	if _, err := state.Save(s.Ctx, &saved, conn); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	var restored connection
	if _, err := state.Load(s.Ctx, &saved, &restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restored.DecRef(s.Ctx)
	if _, ok := restored.fuseConn.(*lostHostConn); !ok {
		t.Fatalf("restored fuseConn is %T, want *lostHostConn", restored.fuseConn)
	}

	for name, c := range map[string]*connection{"before restore": conn, "after restore": &restored} {
		payload := primitive.Uint32(0)
		req := c.NewRequest(creds, 1, 1, echoTestOpcode, &payload, sizeRange{})
		if _, err := c.Call(newInterruptedContext(), req); !linuxerr.Equals(linuxerr.ENOTCONN, err) {
			t.Errorf("Call %s: got error %v, want ENOTCONN", name, err)
		}
	}
}
