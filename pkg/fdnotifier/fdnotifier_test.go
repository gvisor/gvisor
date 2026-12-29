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

//go:build linux
// +build linux

package fdnotifier

import (
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/waiter"
)

// newTestNotifier returns a notifier that dispatches events only when the test
// calls notify.
func newTestNotifier(t *testing.T) *notifier {
	t.Helper()
	epfd, err := unix.EpollCreate1(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := unix.Close(epfd); err != nil {
			t.Errorf("close(%d): %v", epfd, err)
		}
	})
	return &notifier{
		epFD:   epfd,
		fdMap:  make(map[int32]*fdInfo),
		queues: make(map[uint64]*waiter.Queue),
	}
}

func TestStaleEpollEvent(t *testing.T) {
	for _, name := range []string{"ReusedFD", "RearmedFD"} {
		t.Run(name, func(t *testing.T) {
			// Drive epoll and dispatch separately so we can replace the
			// registration after epoll returns an event.
			n := newTestNotifier(t)
			pipe := func() [2]int {
				t.Helper()
				var fds [2]int
				if err := unix.Pipe2(fds[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					unix.Close(fds[0])
					unix.Close(fds[1])
				})
				return fds
			}
			p := pipe()
			fd := int32(p[0])
			readEvent := func(writer int) []unix.EpollEvent {
				t.Helper()
				if _, err := unix.Write(writer, []byte{1}); err != nil {
					t.Fatal(err)
				}
				events := make([]unix.EpollEvent, 1)
				for {
					nr, err := epollWait(n.epFD, events, 0)
					if err == unix.EINTR {
						continue
					}
					if err != nil || nr != 1 || events[0].Events&unix.EPOLLIN == 0 {
						t.Fatalf("epollWait = (%d, %v), events = %+v, want one EPOLLIN", nr, err, events)
					}
					return events
				}
			}

			var oldQueue waiter.Queue
			oldEntry, _ := waiter.NewChannelEntry(waiter.EventIn)
			oldQueue.EventRegister(&oldEntry)
			if err := n.addFD(fd, &oldQueue); err != nil {
				t.Fatal(err)
			}
			stale := readEvent(p[1])
			// Remove the readiness that generated stale before replacing the
			// registration. The next waiter starts with an empty pipe.
			var b [1]byte
			if _, err := unix.Read(p[0], b[:]); err != nil {
				t.Fatal(err)
			}

			var replacement waiter.Queue
			queue := &oldQueue
			if name == "ReusedFD" {
				n.removeFD(fd)
				newPipe := pipe()
				// Replace the underlying open file description at the same FD.
				if err := unix.Dup3(newPipe[0], int(fd), unix.O_CLOEXEC); err != nil {
					t.Fatal(err)
				}
				p[1] = newPipe[1]
				queue = &replacement
				if err := n.addFD(fd, queue); err != nil {
					t.Fatal(err)
				}
			} else {
				n.eventUnregister(fd, queue, &oldEntry)
			}
			defer n.removeFD(fd)
			entry, ch := waiter.NewChannelEntry(waiter.EventIn)
			if err := n.eventRegister(fd, queue, &entry); err != nil {
				t.Fatal(err)
			}
			n.notify(stale)
			select {
			case <-ch:
				t.Error("event from the old epoll registration notified the new waiter")
			default:
			}

			current := readEvent(p[1])
			// MOD keeps the registration that produced current.
			if err := n.addQueuedEvents(fd, queue, &entry, waiter.EventErr); err != nil {
				t.Fatal(err)
			}
			n.notify(current)
			select {
			case <-ch:
			default:
				t.Error("current registration did not notify its waiter")
			}
		})
	}
}

// TestFailedRegistration checks that a failure to register events with the host
// leaves the queue unchanged.
func TestFailedRegistration(t *testing.T) {
	// epoll does not support /dev/null, so each registration fails.
	fd, err := unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := unix.Close(fd); err != nil {
			t.Errorf("close(%d): %v", fd, err)
		}
	})
	n := newTestNotifier(t)
	var queue waiter.Queue
	if err := n.addFD(int32(fd), &queue); err != nil {
		t.Fatal(err)
	}

	entry, _ := waiter.NewChannelEntry(waiter.EventIn)
	if got, want := n.eventRegister(int32(fd), &queue, &entry), error(unix.EPERM); got != want {
		t.Errorf("eventRegister: got error %v, want %v", got, want)
	}
	if !queue.IsEmpty() {
		t.Fatal("eventRegister failed, but the queue is not empty")
	}

	// An FD that is observed with another queue needs no registration.
	var other waiter.Queue
	if err := n.eventRegister(int32(fd), &other, &entry); err != nil {
		t.Errorf("eventRegister with another queue: %v", err)
	}
	n.eventUnregister(int32(fd), &other, &entry)

	// A waiter without events needs no registration.
	entry.Init(waiter.NoopListener{}, 0)
	if err := n.eventRegister(int32(fd), &queue, &entry); err != nil {
		t.Fatal(err)
	}
	if got, want := n.addQueuedEvents(int32(fd), &queue, &entry, waiter.EventIn), error(unix.EPERM); got != want {
		t.Errorf("addQueuedEvents: got error %v, want %v", got, want)
	}
	if got, want := entry.Mask(), waiter.EventMask(0); got != want {
		t.Errorf("addQueuedEvents failed, but the mask is %#x, want %#x", got, want)
	}
}
