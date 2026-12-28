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
	"gvisor.dev/gvisor/pkg/fdnotifier/fdnotifiertest"
	"gvisor.dev/gvisor/pkg/syserr"
)

// TestConnectReturnsRegistrationError checks that a blocking connect that cannot
// register for events fails, because nothing would end its wait.
func TestConnectReturnsRegistrationError(t *testing.T) {
	makeSocket := func(flags int) int {
		t.Helper()
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|flags, unix.IPPROTO_TCP)
		if err != nil {
			t.Fatalf("socket: %v", err)
		}
		t.Cleanup(func() {
			if err := unix.Close(fd); err != nil {
				t.Errorf("close(%d): %v", fd, err)
			}
		})
		return fd
	}
	listener := makeSocket(0 /* flags */)
	if err := unix.Bind(listener, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatalf("bind: %v", err)
	}
	if err := unix.Listen(listener, 1); err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr, err := getsockname(listener)
	if err != nil {
		t.Fatalf("getsockname: %v", err)
	}

	fd := makeSocket(unix.SOCK_NONBLOCK)
	fdnotifiertest.FailAdd(t, fd)
	s := &Socket{family: linux.AF_INET, stype: linux.SOCK_STREAM, fd: fd}
	if err := fdnotifier.AddFD(int32(fd), &s.queue); err != nil {
		t.Fatalf("AddFD: %v", err)
	}
	t.Cleanup(func() { fdnotifier.RemoveFD(int32(fd)) })

	// Connect needs a task only to wait.
	got := s.Connect(nil /* t */, addr, true /* blocking */)
	if want := syserr.FromHost(fdnotifiertest.AddError); got != want {
		t.Errorf("Connect: got error %v, want %v", got, want)
	}
	if !s.queue.IsEmpty() {
		t.Error("a waiter is still registered")
	}
}
