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

package vfs

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Host-backed file descriptions queue the waiter before asking the host to
// monitor the FD. A notification can arrive before that request fails.
type falliblePollFD struct {
	testFD
	waiter.Queue
	err error
}

func (*falliblePollFD) Epollable() bool { return true }

func (fd *falliblePollFD) EventRegister(e *waiter.Entry) error {
	fd.Queue.EventRegister(e)
	if fd.err != nil {
		fd.Notify(waiter.EventIn)
		fd.EventUnregister(e)
	}
	return fd.err
}

// notifyingPollFD is never ready, but its Readiness method notifies its
// waiters, as an event on another task can do while Readiness runs.
type notifyingPollFD struct {
	falliblePollFD
}

func (fd *notifyingPollFD) Readiness(waiter.EventMask) waiter.EventMask {
	fd.Notify(waiter.EventIn)
	return 0
}

// newEpollTest returns an epoll instance, and initializes file as a
// FileDescription that is implemented by impl.
func newEpollTest(t *testing.T, file *FileDescription, impl FileDescriptionImpl) *EpollInstance {
	t.Helper()
	ctx := contexttest.Context(t)
	var vfs VirtualFilesystem
	if err := vfs.Init(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { vfs.Release(ctx) })
	epfd, err := vfs.NewEpollInstanceFD(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { epfd.DecRef(ctx) })
	vd := vfs.NewAnonVirtualDentry("poll")
	defer vd.DecRef(ctx)
	if err := file.Init(impl, linux.O_RDONLY, auth.CredentialsFromContext(ctx), vd.Mount(), vd.Dentry(), &FileDescriptionOptions{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.DecRef(ctx) })
	return epfd.Impl().(*EpollInstance)
}

func TestEpollFailedRegistration(t *testing.T) {
	fd := &falliblePollFD{err: linuxerr.ENOSPC}
	file := &fd.fileDescription.vfsfd
	ep := newEpollTest(t, file, fd)
	const fdnum = 3
	event := linux.EpollEvent{Events: linux.EPOLLIN}
	if got, want := ep.AddInterest(file, fdnum, event), linuxerr.ENOSPC; got != want {
		t.Fatalf("first ADD: got %v, want %v", got, want)
	}
	if got := ep.ReadEvents(nil, 1); len(got) != 0 {
		t.Errorf("events after failed ADD: got %v, want none", got)
	}
	fd.err = nil
	if err := ep.AddInterest(file, fdnum, event); err != nil {
		t.Errorf("retrying ADD: %v", err)
	}
}

// An event during a scan of the ready list must notify the waiters of the epoll
// instance, because the scan may already have found that the file is not ready.
// If the scan calls Readiness with EpollInstance.readyMu locked, which can
// deadlock with a notification on another task, this test deadlocks.
func TestEpollNotifyDuringScan(t *testing.T) {
	for _, tc := range []struct {
		name string
		scan func(ep *EpollInstance) bool
	}{
		{"ReadEvents", func(ep *EpollInstance) bool { return len(ep.ReadEvents(nil, 1)) != 0 }},
		{"Readiness", func(ep *EpollInstance) bool { return ep.Readiness(waiter.ReadableEvents) != 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fd notifyingPollFD
			file := &fd.fileDescription.vfsfd
			ep := newEpollTest(t, file, &fd)
			// AddInterest calls Readiness, which puts file on the ready list.
			if err := ep.AddInterest(file, 3, linux.EpollEvent{Events: linux.EPOLLIN}); err != nil {
				t.Fatal(err)
			}
			e, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
			if err := ep.EventRegister(&e); err != nil {
				t.Fatal(err)
			}
			defer ep.EventUnregister(&e)

			if tc.scan(ep) {
				t.Error("scan reported an event, want none")
			}
			select {
			case <-ch:
			default:
				t.Error("scan did not notify the waiters of the epoll instance")
			}
		})
	}
}
