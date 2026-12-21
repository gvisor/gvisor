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

package hostinet

import (
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/fdnotifier"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/socket"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// closeOnCleanup closes fd when the test ends.
func closeOnCleanup(t *testing.T, fd int) {
	t.Helper()
	t.Cleanup(func() {
		if err := unix.Close(fd); err != nil {
			t.Errorf("close(%d): %v", fd, err)
		}
	})
}

// makeSocketpair returns a non-blocking datagram socket that is connected to
// another one.
func makeSocketpair(t *testing.T) int {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	closeOnCleanup(t, fds[0])
	closeOnCleanup(t, fds[1])
	return fds[0]
}

// failRegistration makes the first registration of fd with the host epoll
// instance of fdnotifier fail with EEXIST.
//
// An epoll instance identifies an entry by the FD number and the file, and
// keeps it while the file is open. So fdnotifier cannot remove the entry of fd
// while fd refers to another file, and cannot add it again afterwards.
func failRegistration(t *testing.T, fd int) {
	t.Helper()
	var queue waiter.Queue
	entry, _ := waiter.NewChannelEntry(waiter.EventIn)
	queue.EventRegister(&entry)
	if err := fdnotifier.AddFD(int32(fd), &queue); err != nil {
		t.Fatalf("AddFD: %v", err)
	}
	saved, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("fcntl(F_DUPFD_CLOEXEC): %v", err)
	}
	closeOnCleanup(t, saved)
	null, err := unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open(/dev/null): %v", err)
	}
	closeOnCleanup(t, null)
	if err := unix.Dup3(null, fd, unix.O_CLOEXEC); err != nil {
		t.Fatalf("dup3: %v", err)
	}
	fdnotifier.RemoveFD(int32(fd))
	if err := unix.Dup3(saved, fd, unix.O_CLOEXEC); err != nil {
		t.Fatalf("dup3: %v", err)
	}
}

// TestBlockingCallsReturnRegistrationError checks that a blocking call that
// cannot register for events fails, because nothing would end its wait.
func TestBlockingCallsReturnRegistrationError(t *testing.T) {
	for _, tc := range []struct {
		name string
		// makeFD returns a non-blocking FD on which call would block.
		makeFD func(t *testing.T) int
		// call runs without a task, which it needs only to wait.
		call func(s *Socket) *syserr.Error
	}{
		{
			name: "Accept",
			makeFD: func(t *testing.T) int {
				fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
				if err != nil {
					t.Fatalf("socket: %v", err)
				}
				closeOnCleanup(t, fd)
				// An empty name makes the host choose an unused address.
				if err := unix.Bind(fd, &unix.SockaddrUnix{}); err != nil {
					t.Fatalf("bind: %v", err)
				}
				if err := unix.Listen(fd, 1); err != nil {
					t.Fatalf("listen: %v", err)
				}
				return fd
			},
			call: func(s *Socket) *syserr.Error {
				_, _, _, err := s.Accept(nil /* t */, false /* peerRequested */, 0 /* flags */, true /* blocking */)
				return err
			},
		},
		{
			name:   "RecvMsg",
			makeFD: makeSocketpair,
			call: func(s *Socket) *syserr.Error {
				_, _, _, _, _, err := s.RecvMsg(nil /* t */, usermem.BytesIOSequence(make([]byte, 1)), 0 /* flags */, false /* haveDeadline */, ktime.Time{}, false /* senderRequested */, 0 /* controlLen */)
				return err
			},
		},
		{
			name: "SendMsg",
			makeFD: func(t *testing.T) int {
				fd := makeSocketpair(t)
				for {
					if _, err := unix.Write(fd, make([]byte, 1)); err == unix.EAGAIN {
						return fd
					} else if err != nil {
						t.Fatalf("write: %v", err)
					}
				}
			},
			call: func(s *Socket) *syserr.Error {
				_, err := s.SendMsg(nil /* t */, usermem.BytesIOSequence(make([]byte, 1)), nil /* to */, 0 /* flags */, false /* haveDeadline */, ktime.Time{}, socket.ControlMessages{})
				return err
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fd := tc.makeFD(t)
			failRegistration(t, fd)
			s := &Socket{family: linux.AF_UNIX, fd: fd}
			if err := fdnotifier.AddFD(int32(fd), &s.queue); err != nil {
				t.Fatalf("AddFD: %v", err)
			}
			t.Cleanup(func() { fdnotifier.RemoveFD(int32(fd)) })

			if got, want := tc.call(s), syserr.FromHost(unix.EEXIST); got != want {
				t.Errorf("got error %v, want %v", got, want)
			}
			if !s.queue.IsEmpty() {
				t.Error("a waiter is still registered")
			}
		})
	}
}
