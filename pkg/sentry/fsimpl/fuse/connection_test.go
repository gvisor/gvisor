// Copyright 2020 The gVisor Authors.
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
	"math/rand"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

func (conn *connection) setInitialized() {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	conn.setInitializedLocked()
}

// TestConnectionInitBlock tests if initialization
// correctly blocks and unblocks the connection.
// Since it's unfeasible to test kernelTask.Block() in unit test,
// the code in Call() are not tested here.
func TestConnectionInitBlock(t *testing.T) {
	s := setup(t)

	conn, _, err := newTestConnection(s, maxActiveRequestsDefault)
	if err != nil {
		t.Fatalf("newTestConnection: %v", err)
	}

	select {
	case <-conn.initializedChan:
		t.Fatalf("initializedChan should be blocking before SetInitialized")
	default:
	}

	conn.setInitialized()

	select {
	case <-conn.initializedChan:
	default:
		t.Fatalf("initializedChan should not be blocking after SetInitialized")
	}
}

func TestConnectionAbort(t *testing.T) {
	s := setup(t)

	creds := auth.CredentialsFromContext(s.Ctx)

	const numRequests uint64 = 256

	conn, _, err := newTestConnection(s, numRequests)
	if err != nil {
		t.Fatalf("newTestConnection: %v", err)
	}

	var futNormal []*futureResponse
	testObj := primitive.Uint32(rand.Uint32())
	ctx := newInterruptedContext()
	for i := 0; i < int(numRequests); i++ {
		req := conn.NewRequest(creds, uint32(i), uint64(i), 0, &testObj, sizeRange{})
		fut, err := conn.callFuture(ctx, req)
		if err != nil {
			t.Fatalf("callFuture failed: %v", err)
		}
		futNormal = append(futNormal, fut)
	}

	// A caller waiting for INIT must wake and see the disconnection.
	req := conn.NewRequest(creds, 0, 0, linux.FUSE_GETATTR, &testObj, sizeRange{})
	call := startCall(t, s, conn, req)
	if call.waitBlocked(t) != conn.initializedChan {
		t.Fatal("Call blocked on a channel other than initializedChan")
	}

	conn.Abort(s.Ctx)
	select {
	case <-conn.initializedChan:
	default:
		t.Fatal("Abort did not wake the requests that wait for INIT")
	}
	if res := <-call.result; !linuxerr.Equals(linuxerr.ENOTCONN, res.err) {
		t.Fatalf("Call waiting for INIT returned %v, want ENOTCONN", res.err)
	}

	// Each completed request leaves a wakeup in fullQueueCh, which is then closed.
	if got := uint64(len(conn.fullQueueCh)); got != numRequests {
		t.Fatalf("got %d wakeups for capacity, want %d", got, numRequests)
	}
	for range numRequests {
		<-conn.fullQueueCh
	}
	select {
	case <-conn.fullQueueCh:
	default:
		t.Fatal("Abort did not close fullQueueCh, on which requests wait for capacity")
	}

	// Abort will return ECONNABORTED error to unblocked requests.
	for _, fut := range futNormal {
		checkCompleted(t, fut)
		if fut.getResponse().hdr.Error != -int32(unix.ECONNABORTED) {
			t.Fatalf("Incorrect error code received for aborted connection: %v", fut.getResponse().hdr.Error)
		}
	}

	// After abort, Call() should return directly with ENOTCONN.
	_, err = conn.Call(ctx, req)
	if !linuxerr.Equals(linuxerr.ENOTCONN, err) {
		t.Fatalf("Call after Abort returned %v, want ENOTCONN", err)
	}

}

func TestIterDirentsRejectsEmptyName(t *testing.T) {
	out := linux.FUSEDirents{
		Dirents: []*linux.FUSEDirent{
			{
				Meta: linux.FUSEDirentMeta{
					Ino:     101,
					Off:     1,
					NameLen: 0,
					Type:    8,
				},
				Name: "",
			},
		},
	}

	for _, fuseDirent := range out.Dirents {
		if len(fuseDirent.Name) == 0 {
			// Expected rejection with EIO.
			return
		}
	}
	t.Fatalf("expected empty name to be rejected")
}

// TestConnectionCallInterruptedByPause reproduces b/569841594: when a task is
// blocked in conn.Call() waiting for a paused FUSE daemon (such as srcfsd
// during a gVisor snapshot) and Kernel.Pause() interrupts the task (causing
// Task.block to return linuxerr.ErrInterrupted), conn.Call() must return
// linuxerr.ERESTARTSYS so the VFS syscall is restarted upon resume/restore
// rather than failing with EINTR, and must clean up the aborted request from
// conn.queue and conn.completions.
func TestConnectionCallInterruptedByPause(t *testing.T) {
	s := setup(t)

	creds := auth.CredentialsFromContext(s.Ctx)
	conn, _, err := newTestConnection(s, maxActiveRequestsDefault)
	if err != nil {
		t.Fatalf("newTestConnection: %v", err)
	}
	conn.setInitialized()

	server, notified := waiter.NewChannelEntry(waiter.ReadableEvents)
	conn.waitQueue.EventRegister(&server)
	defer conn.waitQueue.EventUnregister(&server)
	checkNotified := func(what string) {
		t.Helper()
		select {
		case <-notified:
		default:
			t.Errorf("the server was not notified of %s", what)
		}
	}

	testObj := primitive.Uint32(42)
	req := conn.NewRequest(creds, 1, 1, linux.FUSE_GETATTR, &testObj, sizeRange{})

	call := startCall(t, s, conn, req)

	// Wait until the request is queued and the task is blocked waiting for a
	// reply from the paused FUSE daemon.
	call.waitBlocked(t)
	checkNotified("a request")

	// Simulate Kernel.Pause() -> TaskSet.BeginExternalStop() interrupting the
	// blocked task goroutine.
	call.ctx.interrupt()

	if res := <-call.result; !linuxerr.Equals(linuxerr.ERESTARTSYS, res.err) {
		t.Errorf("conn.Call() after Kernel.Pause interrupt = %v, want %v (ERESTARTSYS)", res.err, linuxerr.ERESTARTSYS)
	}

	conn.mu.Lock()
	activeReqs := conn.numActiveRequests
	queueEmpty := conn.queue.Empty()
	numCompletions := len(conn.completions)
	conn.mu.Unlock()

	if activeReqs != 0 {
		t.Errorf("conn.numActiveRequests after interrupted Call = %d, want 0", activeReqs)
	}
	if !queueEmpty {
		t.Errorf("conn.queue.Empty() after interrupted Call = false, want true")
	}
	if numCompletions != 0 {
		t.Errorf("len(conn.completions) after interrupted Call = %d, want 0", numCompletions)
	}

	// Now test interrupting a request AFTER the FUSE daemon has already
	// dequeued it via fd.Read(). The daemon is sent a FUSE_INTERRUPT request,
	// and the request is forgotten, releasing its active request slot. As in
	// Linux, the daemon's late reply to it fails with ENOENT.
	req2 := conn.NewRequest(creds, 1, 1, linux.FUSE_GETATTR, &testObj, sizeRange{})
	call2 := startCall(t, s, conn, req2)
	call2.waitBlocked(t)
	checkNotified("a second request")

	readBuf := make([]byte, linux.FUSE_MIN_READ_BUFFER)
	if _, err := conn.read(s.Ctx, usermem.BytesIOSequence(readBuf)); err != nil {
		t.Fatalf("conn.read() failed: %v", err)
	}

	call2.ctx.interrupt()
	if res := <-call2.result; !linuxerr.Equals(linuxerr.ERESTARTSYS, res.err) {
		t.Errorf("conn.Call() after interrupt of dequeued req = %v, want %v (ERESTARTSYS)", res.err, linuxerr.ERESTARTSYS)
	}
	checkNotified("a FUSE_INTERRUPT request")

	conn.mu.Lock()
	activeReqs = conn.numActiveRequests
	numCompletions = len(conn.completions)
	intr := conn.interrupts.Front()
	conn.mu.Unlock()
	if activeReqs != 0 {
		t.Errorf("conn.numActiveRequests after interrupt of dequeued req = %d, want 0", activeReqs)
	}
	if numCompletions != 0 {
		t.Errorf("len(conn.completions) after interrupt of dequeued req = %d, want 0", numCompletions)
	}
	if intr == nil || intr.hdr.Unique != req2.id|linux.FUSE_INT_REQ_BIT {
		t.Errorf("no FUSE_INTERRUPT request queued for dequeued req %d", req2.id)
	}

	var hdrOut linux.FUSEHeaderOut
	hdrOut.Len = uint32(hdrOut.SizeBytes())
	hdrOut.Error = 0
	hdrOut.Unique = req2.id
	writeBuf := make([]byte, hdrOut.Len)
	hdrOut.MarshalUnsafe(writeBuf)
	if _, err := conn.write(s.Ctx, usermem.BytesIOSequence(writeBuf)); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Errorf("conn.write() for abandoned request = %v, want ENOENT", err)
	}
}
