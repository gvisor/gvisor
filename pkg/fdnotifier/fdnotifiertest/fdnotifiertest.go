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

// Package fdnotifiertest helps to test the callers of package fdnotifier.
package fdnotifiertest

import (
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/fdnotifier"
	"gvisor.dev/gvisor/pkg/waiter"
)

// AddError is the error of an fdnotifier call that has to add an FD to the host
// epoll instance after FailAdd.
const AddError = unix.EEXIST

// FailAdd makes the host reject each attempt of fdnotifier to add fd to its
// epoll instance. The host rejects fd because it is already there: FailAdd adds
// it, and makes fdnotifier forget it without deleting it.
//
// The host deletes an epoll entry only if both the FD number and the open file
// match, or when the file is closed. So FailAdd removes fd from fdnotifier
// while fd refers to another file.
//
// fdnotifier must not observe fd. It can observe fd afterwards.
func FailAdd(t testing.TB, fd int) {
	t.Helper()
	var queue waiter.Queue
	entry, _ := waiter.NewChannelEntry(waiter.EventIn)
	queue.EventRegister(&entry)
	if err := fdnotifier.AddFD(int32(fd), &queue); err != nil {
		t.Fatalf("AddFD(%d): %v", fd, err)
	}
	saved, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("fcntl(%d, F_DUPFD_CLOEXEC): %v", fd, err)
	}
	defer closeFD(t, saved)
	other, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
	if err != nil {
		t.Fatalf("eventfd: %v", err)
	}
	defer closeFD(t, other)
	if err := unix.Dup3(other, fd, unix.O_CLOEXEC); err != nil {
		t.Fatalf("dup3(%d, %d): %v", other, fd, err)
	}
	fdnotifier.RemoveFD(int32(fd))
	if err := unix.Dup3(saved, fd, unix.O_CLOEXEC); err != nil {
		t.Fatalf("dup3(%d, %d): %v", saved, fd, err)
	}
}

func closeFD(t testing.TB, fd int) {
	t.Helper()
	if err := unix.Close(fd); err != nil {
		t.Errorf("close(%d): %v", fd, err)
	}
}
