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
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// setup returns a system that is destroyed at the end of the test, after the
// goroutines of startGoroutine have returned.
func setup(t *testing.T) *testutil.System {
	t.Helper()
	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("Error creating kernel: %v", err)
	}

	ctx := k.SupervisorContext()
	creds := auth.CredentialsFromContext(ctx)

	k.VFS().MustRegisterFilesystemType(Name, &FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{
		AllowUserList:  true,
		AllowUserMount: true,
	})

	mntns, err := k.VFS().NewMountNamespace(ctx, creds, "", "tmpfs", &vfs.MountOptions{}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace(): %v", err)
	}

	s := testutil.NewSystem(ctx, t, k.VFS(), mntns)
	t.Cleanup(s.Destroy)
	return s
}

// newTestConnection creates a fuse connection that the sentry can communicate with
// and the FD for the server to communicate with.
func newTestConnection(system *testutil.System, maxActiveRequests uint64) (*connection, *vfs.FileDescription, error) {
	fuseDev := &DeviceFD{}

	vd := system.VFS.NewAnonVirtualDentry("fuse")
	defer vd.DecRef(system.Ctx)
	if err := fuseDev.vfsfd.Init(fuseDev, linux.O_RDWR, auth.CredentialsFromContext(system.Ctx), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
		return nil, nil, err
	}

	fsopts := filesystemOptions{
		maxActiveRequests: maxActiveRequests,
	}
	fuseDev.mu.Lock()
	conn := newFUSEConnection(system.Ctx, fuseDev, &fsopts)
	fuseDev.conn = conn
	fuseDev.mu.Unlock()

	// Fake the connection being properly initialized for testing purposes.
	conn.mu.Lock()
	conn.connInitSuccess = true
	conn.mu.Unlock()
	return conn, &fuseDev.vfsfd, nil
}

// newTestFilesystem creates a filesystem that the sentry can communicate with
// and the FD for the server to communicate with.
func newTestFilesystem(system *testutil.System, fd *vfs.FileDescription, maxActiveRequests uint64) (*filesystem, error) {
	fuseFD, ok := fd.Impl().(*DeviceFD)
	if !ok {
		return nil, fmt.Errorf("newTestFilesystem: FD is %T, not a FUSE device", fd)
	}
	fsopts := filesystemOptions{
		maxActiveRequests: maxActiveRequests,
	}

	fuseFD.mu.Lock()
	defer fuseFD.mu.Unlock()
	return newFUSEFilesystem(system.Ctx, system.VFS, &FilesystemType{}, fuseFD, 0, &fsopts), nil
}

// newContext returns a new context for one goroutine. A context does not support
// concurrent use.
func newContext(s *testutil.System) context.Context {
	return kernel.KernelFromContext(s.Ctx).SupervisorContext()
}

// startGoroutine runs f in a goroutine, and returns a channel that is closed
// when f returns. At the end of the test, it calls stop, which must make f
// return, and waits for f.
func startGoroutine(t *testing.T, stop func(), f func()) <-chan struct{} {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	t.Cleanup(func() {
		stop()
		<-done
	})
	return done
}

// blockContext is the context of a client goroutine. The first call of Block
// sends the channel that it waits for to blocked. Block returns
// linuxerr.ErrInterrupted after interrupt is called, like that of a task that
// Kernel.Pause interrupts.
type blockContext struct {
	context.Context
	blocked     chan (<-chan struct{})
	interrupted chan struct{}
	interrupt   func()
}

func newBlockContext(s *testutil.System) *blockContext {
	interrupted := make(chan struct{})
	return &blockContext{
		Context:     newContext(s),
		blocked:     make(chan (<-chan struct{}), 1),
		interrupted: interrupted,
		interrupt:   sync.OnceFunc(func() { close(interrupted) }),
	}
}

// newInterruptedContext returns a context for a call that must not wait. A wait
// for initialization, capacity or a reply fails instead of blocking the test.
func newInterruptedContext() context.Context {
	interrupted := make(chan struct{})
	close(interrupted)
	return &blockContext{Context: context.Background(), interrupted: interrupted}
}

// Block implements context.Blocker.Block.
func (c *blockContext) Block(ch <-chan struct{}) error {
	select {
	case c.blocked <- ch:
	default:
	}
	select {
	case <-ch:
		return nil
	case <-c.interrupted:
		return linuxerr.ErrInterrupted
	}
}

// clientCall is a connection.Call in a goroutine.
type clientCall struct {
	ctx    *blockContext
	result chan callResult
}

type callResult struct {
	resp *Response
	err  error
}

// startCall sends r in a goroutine, which is interrupted at the end of the test.
func startCall(t *testing.T, s *testutil.System, conn *connection, r *Request) *clientCall {
	t.Helper()
	c := &clientCall{ctx: newBlockContext(s), result: make(chan callResult, 1)}
	startGoroutine(t, c.ctx.interrupt, func() {
		resp, err := conn.Call(c.ctx, r)
		c.result <- callResult{resp: resp, err: err}
	})
	return c
}

// waitBlocked waits until the call blocks, and returns the channel that it waits
// for.
func (c *clientCall) waitBlocked(t *testing.T) <-chan struct{} {
	t.Helper()
	select {
	case ch := <-c.ctx.blocked:
		return ch
	case res := <-c.result:
		t.Fatalf("Call returned %v, want it to block", res.err)
		return nil
	}
}

// checkCompleted checks that the request of fut has been completed.
func checkCompleted(t *testing.T, fut *futureResponse) {
	t.Helper()
	select {
	case <-fut.ch:
	default:
		t.Fatalf("request %d has not been completed", fut.unique)
	}
}

// startDeviceServer starts a FUSE server that reads requests from fd until the
// end of the test. handle replies to a request. If the server fails, it aborts
// conn, so that the requests that wait for a reply fail.
func startDeviceServer(
	t *testing.T,
	s *testutil.System,
	conn *connection,
	fd *vfs.FileDescription,
	handle func(ctx context.Context, hdr linux.FUSEHeaderIn, payload []byte) error,
) {
	t.Helper()
	ctx := newContext(s)
	stopped := make(chan struct{})
	startGoroutine(t, func() { close(stopped) }, func() {
		if err := serveDevice(ctx, fd, stopped, handle); err != nil {
			t.Errorf("server: %v", err)
			conn.Abort(ctx)
		}
	})
}

// serveDevice passes requests from fd to handle until stopped is closed. It does
// not block a task, unlike read(2).
func serveDevice(
	ctx context.Context,
	fd *vfs.FileDescription,
	stopped <-chan struct{},
	handle func(ctx context.Context, hdr linux.FUSEHeaderIn, payload []byte) error,
) error {
	dev := fd.Impl().(*DeviceFD)
	w, ready := waiter.NewChannelEntry(waiter.ReadableEvents)
	if err := dev.EventRegister(&w); err != nil {
		return fmt.Errorf("EventRegister: %w", err)
	}
	defer dev.EventUnregister(&w)
	buf := make([]byte, linux.FUSE_MIN_READ_BUFFER)
	for {
		n, err := dev.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			select {
			case <-ready:
				continue
			case <-stopped:
				return nil
			}
		}
		if err != nil {
			return fmt.Errorf("read: %w", err)
		}
		hdr, payload, err := parseRequest(buf[:n])
		if err != nil {
			return err
		}
		if err := handle(ctx, hdr, payload); err != nil {
			return err
		}
		// The request is complete, so it does not accept a second reply. If it did,
		// the client could wait forever.
		if err := sendDeviceReply(ctx, fd, hdr.Unique, -int32(unix.ENOMSG), nil); !errors.Is(err, linuxerr.ENOENT) {
			return fmt.Errorf("second reply to request %d: got error %v, want %v", hdr.Unique, err, linuxerr.ENOENT)
		}
	}
}

// sendDeviceReply writes a reply to fd.
func sendDeviceReply(
	ctx context.Context,
	fd *vfs.FileDescription,
	unique linux.FUSEOpID,
	errno int32,
	payload []byte,
) error {
	hdr := linux.FUSEHeaderOut{
		Len:    linux.SizeOfFUSEHeaderOut + uint32(len(payload)),
		Error:  errno,
		Unique: unique,
	}
	if _, err := fd.Write(ctx, usermem.BytesIOSequence(marshalReply(hdr, payload)), vfs.WriteOptions{}); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}

// startSocketServer starts a FUSE server that reads requests from serverFD until
// the connection ends. handle replies to a request. The connection ends at the
// end of the test, or if the server fails, so that the requests that wait for a
// reply fail.
//
// Register the cleanup function that closes serverFD before calling this
// function.
func startSocketServer(
	t *testing.T,
	serverFD int,
	handle func(hdr linux.FUSEHeaderIn, payload []byte) error,
) {
	t.Helper()
	disconnect := func() { shutdownSocket(t, serverFD) }
	startGoroutine(t, disconnect, func() {
		defer disconnect()
		if err := serveSocket(serverFD, handle); err != nil {
			t.Errorf("server: %v", err)
		}
	})
}

// serveSocket passes requests from serverFD to handle until the client ends the
// connection. After handle, it sends an error reply to the same request.
func serveSocket(serverFD int, handle func(hdr linux.FUSEHeaderIn, payload []byte) error) error {
	for {
		hdr, payload, err := readSocketRequest(serverFD, 0)
		if err == nil {
			err = handle(hdr, payload)
		}
		if err == nil {
			// The client ignores this second reply, unless it dropped the first
			// one. The request then fails instead of waiting forever.
			err = sendSocketReply(serverFD, linux.FUSEHeaderOut{
				Len:    linux.SizeOfFUSEHeaderOut,
				Error:  -int32(unix.ENOMSG),
				Unique: hdr.Unique,
			}, nil)
		}
		// The client can end the connection without waiting for each reply, such
		// as the one to FUSE_RELEASE.
		if errors.Is(err, io.EOF) || errors.Is(err, unix.EPIPE) || errors.Is(err, unix.ECONNRESET) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// readSocketRequest reads a request from serverFD with the given recvfrom(2)
// flags. It returns io.EOF if the connection has ended.
func readSocketRequest(serverFD, flags int) (linux.FUSEHeaderIn, []byte, error) {
	buf := make([]byte, 64*1024)
	n, _, err := unix.Recvfrom(serverFD, buf, flags)
	if err != nil {
		return linux.FUSEHeaderIn{}, nil, fmt.Errorf("read: %w", err)
	}
	if n == 0 {
		return linux.FUSEHeaderIn{}, nil, io.EOF
	}
	return parseRequest(buf[:n])
}

// sendSocketReply writes a reply to serverFD. hdr.Len can be different from the
// length of the reply.
func sendSocketReply(serverFD int, hdr linux.FUSEHeaderOut, payload []byte) error {
	if _, err := unix.Write(serverFD, marshalReply(hdr, payload)); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}

// shutdownSocket ends the connection of fd, which wakes the readers and writers
// on both sides.
func shutdownSocket(t *testing.T, fd int) {
	t.Helper()
	if err := unix.Shutdown(fd, unix.SHUT_RDWR); err != nil {
		t.Errorf("Shutdown: %v", err)
	}
}

// parseRequest returns the header and the payload of a request.
func parseRequest(buf []byte) (linux.FUSEHeaderIn, []byte, error) {
	if len(buf) < int(linux.SizeOfFUSEHeaderIn) {
		return linux.FUSEHeaderIn{}, nil, fmt.Errorf("got a request of %d bytes, want at least %d", len(buf), linux.SizeOfFUSEHeaderIn)
	}
	var hdr linux.FUSEHeaderIn
	payload := hdr.UnmarshalUnsafe(buf)
	return hdr, payload, nil
}

// marshalReply returns the bytes of a reply.
func marshalReply(hdr linux.FUSEHeaderOut, payload []byte) []byte {
	buf := make([]byte, linux.SizeOfFUSEHeaderOut)
	hdr.MarshalUnsafe(buf)
	return append(buf, payload...)
}
