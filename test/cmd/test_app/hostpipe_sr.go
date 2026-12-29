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

// hostpipeSR verifies poll, epoll_wait, FIONREAD, and read on imported host
// pipes across checkpoint/restore and checkpoint/resume.
type hostpipeSR struct {
	dir     string
	fd      int
	hupFD   int
	bufLen  int
	moreLen int
	hupLen  int
}

// Name implements subcommands.Command.Name.
func (*hostpipeSR) Name() string {
	return "hostpipe-sr"
}

// Synopsis implements subcommands.Command.Synopsis.
func (*hostpipeSR) Synopsis() string {
	return "verifies host pipe readiness and FIONREAD across checkpoint/restore"
}

// Usage implements subcommands.Command.Usage.
func (*hostpipeSR) Usage() string {
	return "hostpipe-sr --dir=<path> --fd=<n> --hup-fd=<n> --buf-len=<n> --more-len=<n> --hup-len=<n>"
}

// SetFlags implements subcommands.Command.SetFlags.
func (h *hostpipeSR) SetFlags(f *flag.FlagSet) {
	f.StringVar(&h.dir, "dir", "", "directory for synchronization and result files")
	f.IntVar(&h.fd, "fd", 5, "host pipe FD for buffered + new data checks")
	f.IntVar(&h.hupFD, "hup-fd", 6, "host pipe FD for buffered + HUP checks")
	f.IntVar(&h.bufLen, "buf-len", 5, "bytes written to fd before checkpoint")
	f.IntVar(&h.moreLen, "more-len", 6, "bytes written to fd after checkpoint")
	f.IntVar(&h.hupLen, "hup-len", 3, "bytes written to hup-fd before checkpoint")
}

func waitFile(path string) {
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	log.Fatalf("timed out waiting for %q", path)
}

func touchFile(path string, content string) {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0644); err != nil {
		log.Fatalf("WriteFile(%q): %v", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		log.Fatalf("Rename(%q, %q): %v", tmp, path, err)
	}
}

func pollFD(fd int) (int, int16, error) {
	pfds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(pfds, 0)
		if err == unix.EINTR {
			continue
		}
		return n, pfds[0].Revents, err
	}
}

func epollWaitFD(epfd int) (int, uint32, error) {
	var events [1]unix.EpollEvent
	for {
		n, err := unix.EpollWait(epfd, events[:], 0)
		if err == unix.EINTR {
			continue
		}
		if n <= 0 {
			return n, 0, err
		}
		return n, events[0].Events, err
	}
}

func fionreadFD(fd int) (int, error) {
	// On Linux, FIONREAD and TIOCINQ have the same value (0x541B).
	return unix.IoctlGetInt(fd, unix.TIOCINQ)
}

func readExact(fd int, n int) (string, error) {
	buf := make([]byte, n)
	got := 0
	for got < n {
		r, err := unix.Read(fd, buf[got:])
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return string(buf[:got]), err
		}
		if r == 0 {
			return string(buf[:got]), fmt.Errorf("unexpected EOF after %d/%d bytes", got, n)
		}
		got += r
	}
	return string(buf), nil
}

// Execute implements subcommands.Command.Execute.
func (h *hostpipeSR) Execute(ctx context.Context, f *flag.FlagSet, args ...any) subcommands.ExitStatus {
	if h.dir == "" {
		log.Fatalf("--dir is required")
	}
	fail := func(format string, a ...any) subcommands.ExitStatus {
		msg := fmt.Sprintf("FAIL: "+format+"\n", a...)
		touchFile(filepath.Join(h.dir, "result"), msg)
		return subcommands.ExitFailure
	}

	epBefore, err := unix.EpollCreate1(0)
	if err != nil {
		return fail("EpollCreate1(before): %v", err)
	}
	defer unix.Close(epBefore)
	if err := unix.EpollCtl(epBefore, unix.EPOLL_CTL_ADD, h.fd, &unix.EpollEvent{
		Events: unix.EPOLLIN,
		Fd:     int32(h.fd),
	}); err != nil {
		return fail("EpollCtl(before): %v", err)
	}

	// Signal host that epoll is registered and we are ready for writes + checkpoint.
	touchFile(filepath.Join(h.dir, "ready"), "1\n")
	waitFile(filepath.Join(h.dir, "step1"))

	// Step 1: Host pipe is empty while checkpoint-buffered data sits in the sentry.
	if n, rev, err := pollFD(h.fd); err != nil || n != 1 || rev != unix.POLLIN {
		return fail("step1 poll(fd): got (%d, %#x, %v), want (1, %#x, nil)", n, rev, err, unix.POLLIN)
	}
	if n, ev, err := epollWaitFD(epBefore); err != nil || n != 1 || ev != unix.EPOLLIN {
		return fail("step1 epoll(before): got (%d, %#x, %v), want (1, %#x, nil)", n, ev, err, unix.EPOLLIN)
	}

	epAfter, err := unix.EpollCreate1(0)
	if err != nil {
		return fail("EpollCreate1(after): %v", err)
	}
	defer unix.Close(epAfter)
	if err := unix.EpollCtl(epAfter, unix.EPOLL_CTL_ADD, h.fd, &unix.EpollEvent{
		Events: unix.EPOLLIN,
		Fd:     int32(h.fd),
	}); err != nil {
		return fail("EpollCtl(after): %v", err)
	}
	if n, ev, err := epollWaitFD(epAfter); err != nil || n != 1 || ev != unix.EPOLLIN {
		return fail("step1 epoll(after): got (%d, %#x, %v), want (1, %#x, nil)", n, ev, err, unix.EPOLLIN)
	}

	if avail, err := fionreadFD(h.fd); err != nil || avail != h.bufLen {
		return fail("step1 FIONREAD(fd): got (%d, %v), want (%d, nil)", avail, err, h.bufLen)
	}

	// Partial read leaves remaining buffered bytes readable and accounted in FIONREAD.
	part, err := readExact(h.fd, 2)
	if err != nil || part != "he" {
		return fail("step1 partial read: got (%q, %v), want (\"he\", nil)", part, err)
	}
	remBuf := h.bufLen - 2
	if avail, err := fionreadFD(h.fd); err != nil || avail != remBuf {
		return fail("step1 FIONREAD(fd) after partial read: got (%d, %v), want (%d, nil)", avail, err, remBuf)
	}
	if n, rev, err := pollFD(h.fd); err != nil || n != 1 || rev != unix.POLLIN {
		return fail("step1 poll(fd) after partial read: got (%d, %#x, %v), want (1, %#x, nil)", n, rev, err, unix.POLLIN)
	}

	// Check hupFD where writer was closed after checkpoint while buffered data remains.
	wantHupMask := int16(unix.POLLIN | unix.POLLHUP)
	if n, rev, err := pollFD(h.hupFD); err != nil || n != 1 || rev != wantHupMask {
		return fail("step1 poll(hupFD): got (%d, %#x, %v), want (1, %#x, nil)", n, rev, err, wantHupMask)
	}
	if avail, err := fionreadFD(h.hupFD); err != nil || avail != h.hupLen {
		return fail("step1 FIONREAD(hupFD): got (%d, %v), want (%d, nil)", avail, err, h.hupLen)
	}
	hupData, err := readExact(h.hupFD, h.hupLen)
	if err != nil || hupData != "bye" {
		return fail("step1 read(hupFD): got (%q, %v), want (\"bye\", nil)", hupData, err)
	}
	if avail, err := fionreadFD(h.hupFD); err != nil || avail != 0 {
		return fail("step1 FIONREAD(hupFD) after drain: got (%d, %v), want (0, nil)", avail, err)
	}
	if n, rev, err := pollFD(h.hupFD); err != nil || n != 1 || rev != unix.POLLHUP {
		return fail("step1 poll(hupFD) after drain: got (%d, %#x, %v), want (1, %#x, nil)", n, rev, err, unix.POLLHUP)
	}

	// Ask host to write more bytes to fd while buffered bytes remain.
	touchFile(filepath.Join(h.dir, "step1_done"), "1\n")
	waitFile(filepath.Join(h.dir, "step2"))

	wantTotal := remBuf + h.moreLen
	if avail, err := fionreadFD(h.fd); err != nil || avail != wantTotal {
		return fail("step2 FIONREAD(fd): got (%d, %v), want (%d, nil)", avail, err, wantTotal)
	}
	rest, err := readExact(h.fd, wantTotal)
	if err != nil || rest != "lloworld!" {
		return fail("step2 read(fd): got (%q, %v), want (\"lloworld!\", nil)", rest, err)
	}
	if avail, err := fionreadFD(h.fd); err != nil || avail != 0 {
		return fail("step2 FIONREAD(fd) after drain: got (%d, %v), want (0, nil)", avail, err)
	}
	if n, rev, err := pollFD(h.fd); err != nil || n != 0 || rev != 0 {
		return fail("step2 poll(fd) after drain: got (%d, %#x, %v), want (0, 0, nil)", n, rev, err)
	}

	touchFile(filepath.Join(h.dir, "result"), "OK\n")
	return subcommands.ExitSuccess
}
