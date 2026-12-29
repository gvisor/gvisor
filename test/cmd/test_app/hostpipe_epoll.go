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

package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/google/subcommands"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/runsc/flag"
)

// hostpipeEpoll registers empty host pipes with one epoll instance, and
// verifies that epoll_wait reports each of them when the host writes to them
// during a checkpoint. It waits in epoll_wait during the checkpoint.
type hostpipeEpoll struct {
	dir     string
	firstFD int
	numFDs  int
}

// Name implements subcommands.Command.Name.
func (*hostpipeEpoll) Name() string {
	return "hostpipe-epoll"
}

// Synopsis implements subcommands.Command.Synopsis.
func (*hostpipeEpoll) Synopsis() string {
	return "verifies that epoll reports host pipes written to during a checkpoint"
}

// Usage implements subcommands.Command.Usage.
func (*hostpipeEpoll) Usage() string {
	return "hostpipe-epoll --dir=<path> [--first-fd=<n> --num-fds=<n>] [fifo path]..."
}

// SetFlags implements subcommands.Command.SetFlags.
func (h *hostpipeEpoll) SetFlags(f *flag.FlagSet) {
	f.StringVar(&h.dir, "dir", "", "directory for synchronization and result files")
	f.IntVar(&h.firstFD, "first-fd", 0, "first inherited host pipe FD")
	f.IntVar(&h.numFDs, "num-fds", 0, "number of inherited host pipe FDs")
}

// Execute implements subcommands.Command.Execute.
func (h *hostpipeEpoll) Execute(ctx context.Context, f *flag.FlagSet, args ...any) subcommands.ExitStatus {
	if h.dir == "" {
		log.Fatalf("--dir is required")
	}
	fail := func(format string, a ...any) subcommands.ExitStatus {
		touchFile(filepath.Join(h.dir, "result"), fmt.Sprintf("FAIL: "+format+"\n", a...))
		return subcommands.ExitFailure
	}

	// pending contains the FDs that epoll_wait has not reported yet.
	pending := make(map[int32]struct{})
	for i := 0; i < h.numFDs; i++ {
		pending[int32(h.firstFD+i)] = struct{}{}
	}
	for _, path := range f.Args() {
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK, 0)
		if err != nil {
			return fail("open(%q): %v", path, err)
		}
		pending[int32(fd)] = struct{}{}
	}
	total := len(pending)
	epfd, err := unix.EpollCreate1(0)
	if err != nil {
		return fail("epoll_create1: %v", err)
	}
	for fd := range pending {
		if err := unix.EpollCtl(epfd, unix.EPOLL_CTL_ADD, int(fd), &unix.EpollEvent{Events: unix.EPOLLIN, Fd: fd}); err != nil {
			return fail("epoll_ctl(%d): %v", fd, err)
		}
	}

	touchFile(filepath.Join(h.dir, "ready"), "1\n")

	// The host creates this file after the checkpoint and all writes. Do not
	// exit before that, even if epoll_wait has reported all pipes: the
	// container must be running during the checkpoint.
	writtenPath := filepath.Join(h.dir, "written")
	var deadline time.Time
	events := make([]unix.EpollEvent, total)
	for deadline.IsZero() || (len(pending) > 0 && time.Now().Before(deadline)) {
		n, err := unix.EpollWait(epfd, events, 100 /* msec */)
		if err != nil && err != unix.EINTR {
			return fail("epoll_wait: %v", err)
		}
		for i := 0; i < n; i++ {
			// Read the data, so that the next epoll_wait blocks.
			fd := events[i].Fd
			if data, err := readExact(int(fd), 1); err != nil {
				return fail("read(%d): got (%q, %v), want 1 byte", fd, data, err)
			}
			delete(pending, fd)
		}
		if deadline.IsZero() {
			if _, err := os.Stat(writtenPath); err == nil {
				deadline = time.Now().Add(5 * time.Second)
			}
		}
	}
	if len(pending) > 0 {
		unreported := 0
		for fd := range pending {
			if _, rev, err := pollFD(int(fd)); err == nil && rev&unix.POLLIN != 0 {
				unreported++
			}
		}
		return fail("epoll_wait did not report %d of %d pipes; poll reports POLLIN on %d of these", len(pending), total, unreported)
	}

	touchFile(filepath.Join(h.dir, "result"), "OK\n")
	return subcommands.ExitSuccess
}
