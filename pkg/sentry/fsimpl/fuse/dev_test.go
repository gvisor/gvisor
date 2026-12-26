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
	"fmt"
	"math/rand"
	"sync"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// echoTestOpcode is the Opcode used during testing. The server used in tests
// will simply echo the payload back with the appropriate headers.
const echoTestOpcode linux.FUSEOpcode = 1000

// TestFUSECommunication tests that the communication layer between the Sentry and the
// FUSE server daemon works as expected.
func TestFUSECommunication(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	creds := auth.CredentialsFromContext(s.Ctx)

	// Create test cases with different number of concurrent clients and servers.
	testCases := []struct {
		Name              string
		NumClients        int
		NumServers        int
		MaxActiveRequests uint64
	}{
		{
			Name:              "SingleClientSingleServer",
			NumClients:        1,
			NumServers:        1,
			MaxActiveRequests: maxActiveRequestsDefault,
		},
		{
			Name:              "SingleClientMultipleServers",
			NumClients:        1,
			NumServers:        10,
			MaxActiveRequests: maxActiveRequestsDefault,
		},
		{
			Name:              "MultipleClientsSingleServer",
			NumClients:        10,
			NumServers:        1,
			MaxActiveRequests: maxActiveRequestsDefault,
		},
		{
			Name:              "MultipleClientsMultipleServers",
			NumClients:        10,
			NumServers:        10,
			MaxActiveRequests: maxActiveRequestsDefault,
		},
		{
			Name:              "RequestCapacityFull",
			NumClients:        10,
			NumServers:        1,
			MaxActiveRequests: 1,
		},
		{
			Name:              "RequestCapacityContinuouslyFull",
			NumClients:        100,
			NumServers:        2,
			MaxActiveRequests: 2,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.Name, func(t *testing.T) {
			conn, fd, err := newTestConnection(s, testCase.MaxActiveRequests)
			if err != nil {
				t.Fatalf("newTestConnection: %v", err)
			}
			conn.setInitialized()

			type client struct {
				ctx  *blockContext
				done chan struct{}
			}
			clients := make([]client, testCase.NumClients)
			for i := range clients {
				c := client{
					ctx:  &blockContext{Context: s.Ctx, blocked: make(chan struct{})},
					done: make(chan struct{}),
				}
				clients[i] = c
				go func() {
					defer close(c.done)
					if err := fuseClientRun(c.ctx, conn, creds, uint32(i)); err != nil {
						t.Errorf("client %d: %v", i, err)
					}
				}()
			}

			// Without a server, each client blocks: it waits for a reply, or for
			// capacity to send its request.
			for _, c := range clients {
				select {
				case <-c.ctx.blocked:
				case <-c.done:
				}
			}
			wantActive := min(uint64(testCase.NumClients), testCase.MaxActiveRequests)
			checkActiveRequests(t, conn, wantActive)

			killServers := make(chan struct{})
			var servers sync.WaitGroup
			for i := range testCase.NumServers {
				servers.Go(func() {
					if err := fuseServerRun(s.Ctx, fd, killServers); err != nil {
						t.Errorf("server %d: %v", i, err)
						// Wake the clients that wait for this server.
						conn.Abort(s.Ctx)
					}
				})
			}

			for _, c := range clients {
				<-c.done
			}
			close(killServers)
			servers.Wait()
			checkActiveRequests(t, conn, 0)
		})
	}
}

// checkActiveRequests checks the number of requests that wait for a reply.
func checkActiveRequests(t *testing.T, conn *connection, want uint64) {
	t.Helper()
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if got := conn.numActiveRequests; got != want {
		t.Errorf("got %d active requests, want %d", got, want)
	}
	if got := uint64(len(conn.completions)); got != want {
		t.Errorf("got %d requests in completions, want %d", got, want)
	}
}

func TestReuseFd(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	_, fd, err := newTestConnection(s, maxActiveRequestsDefault)
	if err != nil {
		t.Fatalf("newTestConnection: %v", err)
	}
	fs1, err := newTestFilesystem(s, fd, maxActiveRequestsDefault)
	if err != nil {
		t.Fatalf("newTestFilesystem: %v", err)
	}
	defer fs1.Release(s.Ctx)
	fs2, err := newTestFilesystem(s, fd, maxActiveRequestsDefault)
	if err != nil {
		t.Fatalf("newTestFilesystem: %v", err)
	}
	defer fs2.Release(s.Ctx)
	if fs1.conn != fs2.conn {
		t.Errorf("second fs connection = %v, want = %v", fs2.conn, fs1.conn)
	}

	// A second mount of the same descriptor still uses its original
	// connection after abort. Its registered waiters belong to that queue.
	fs1.conn.Abort(s.Ctx)
	fs3, err := newTestFilesystem(s, fd, maxActiveRequestsDefault)
	if err != nil {
		t.Fatalf("newTestFilesystem after abort: %v", err)
	}
	defer fs3.Release(s.Ctx)
	if fs3.conn != fs1.conn {
		t.Error("mounting an aborted FUSE device replaced its connection")
	}
}

func TestEpollAfterAbort(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	conn, fd, err := newTestConnection(s, maxActiveRequestsDefault)
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(s.Ctx)
	epfd, err := s.VFS.NewEpollInstanceFD(s.Ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		epfd.DecRef(s.Ctx)
		if !conn.waitQueue.IsEmpty() {
			t.Error("closing epoll left a waiter on the aborted connection")
		}
	}()
	ep := epfd.Impl().(*vfs.EpollInstance)
	event := linux.EpollEvent{Events: linux.EPOLLIN | linux.EPOLLONESHOT}
	const fdNum = 3
	if err := ep.AddInterest(fd, fdNum, event); err != nil {
		t.Fatal(err)
	}
	conn.Abort(s.Ctx)
	if err := ep.DeleteInterest(fd, fdNum); err != nil {
		t.Fatal(err)
	}
	if !conn.waitQueue.IsEmpty() {
		t.Fatal("EPOLL_CTL_DEL left a waiter on the aborted connection")
	}
	if err := ep.AddInterest(fd, fdNum, event); err != nil {
		t.Fatalf("EPOLL_CTL_ADD after abort: %v", err)
	}
	if got := ep.ReadEvents(nil, 1); len(got) != 1 || got[0].Events != linux.EPOLLERR {
		t.Errorf("events after abort = %v, want one EPOLLERR", got)
	}
}

// ReadTest is analogous to vfs.FileDescription.Read and reads from the FUSE
// device. However, it does so by - not blocking the task that is calling - and
// instead just waits on a channel. The behaviour is essentially the same as
// DeviceFD.Read except it guarantees that the task is not blocked.
func ReadTest(
	ctx context.Context,
	fd *vfs.FileDescription,
	inIOseq usermem.IOSequence,
	killServer <-chan struct{},
) (int64, bool, error) {
	var err error
	var n, total int64

	dev := fd.Impl().(*DeviceFD)

	// Register for notifications.
	w, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
	dev.EventRegister(&w)
	defer dev.EventUnregister(&w)
	for {
		// Issue the request and break out if it completes with anything other than
		// "would block".
		n, err = dev.Read(ctx, inIOseq, vfs.ReadOptions{})
		total += n
		if err != linuxerr.ErrWouldBlock {
			break
		}

		// Wait for a notification that we should retry.
		// Emulate the blocking for when no requests are available
		select {
		case <-ch:
		case <-killServer:
			// Server killed by the main program.
			return 0, true, nil
		}
	}

	return total, false, err
}

// fuseClientRun emulates all the actions of a normal FUSE request. It creates
// a header, a payload, calls the server, waits for the response, and processes
// the response. It uses id as the PID and the inode ID.
func fuseClientRun(
	ctx context.Context,
	conn *connection,
	creds *auth.Credentials,
	id uint32,
) error {
	testObj := primitive.Uint32(rand.Uint32())
	req := conn.NewRequest(creds, id, uint64(id), echoTestOpcode, &testObj, sizeOf(&testObj))

	resp, err := conn.Call(ctx, req)
	if err != nil {
		return fmt.Errorf("call: %w", err)
	}
	if err := resp.Error(); err != nil {
		return fmt.Errorf("server responded with an error: %w", err)
	}

	var respTestPayload primitive.Uint32
	if err := resp.UnmarshalPayload(&respTestPayload); err != nil {
		return fmt.Errorf("UnmarshalPayload: %w", err)
	}
	if resp.hdr.Unique != req.hdr.Unique {
		return fmt.Errorf("got a response to request %d, want %d", resp.hdr.Unique, req.hdr.Unique)
	}
	if respTestPayload != testObj {
		return fmt.Errorf("got payload %d, want %d", respTestPayload, testObj)
	}
	return nil
}

// fuseServerRun emulates all the actions of a simple FUSE server that simply
// reads a request and echos the same struct back as a response using the
// appropriate headers. It returns nil after killServer is closed.
func fuseServerRun(ctx context.Context, fd *vfs.FileDescription, killServer <-chan struct{}) error {
	for {
		var readPayload primitive.Uint32
		payloadLen := uint32(readPayload.SizeBytes())

		// The read buffer must meet some certain size criteria.
		inBuf := make([]byte, max(linux.SizeOfFUSEHeaderIn+payloadLen, linux.FUSE_MIN_READ_BUFFER))
		n, serverKilled, err := ReadTest(ctx, fd, usermem.BytesIOSequence(inBuf), killServer)
		if err != nil {
			return fmt.Errorf("read: %w", err)
		}
		if serverKilled {
			return nil
		}
		if want := int64(linux.SizeOfFUSEHeaderIn + payloadLen); n != want {
			return fmt.Errorf("read: got a request of %d bytes, want %d", n, want)
		}

		var readFUSEHeaderIn linux.FUSEHeaderIn
		readPayload.UnmarshalUnsafe(readFUSEHeaderIn.UnmarshalUnsafe(inBuf))
		if got := readFUSEHeaderIn.Opcode; got != echoTestOpcode {
			return fmt.Errorf("read: got opcode %d, want %d", got, echoTestOpcode)
		}

		// Echo the payload back.
		outBuf := make([]byte, linux.SizeOfFUSEHeaderOut+payloadLen)
		outHeader := linux.FUSEHeaderOut{
			Len:    linux.SizeOfFUSEHeaderOut + payloadLen,
			Error:  0,
			Unique: readFUSEHeaderIn.Unique,
		}
		outHeader.MarshalUnsafe(outBuf[:linux.SizeOfFUSEHeaderOut])
		readPayload.MarshalUnsafe(outBuf[linux.SizeOfFUSEHeaderOut:])
		if _, err := fd.Write(ctx, usermem.BytesIOSequence(outBuf), vfs.WriteOptions{}); err != nil {
			return fmt.Errorf("write: %w", err)
		}
	}
}
