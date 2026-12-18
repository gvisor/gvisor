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
	"log"
	"os"

	"github.com/google/subcommands"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/runsc/flag"
)

type mmapReopen struct {
	path   string
	want   string
	copyUp bool
}

func (*mmapReopen) Name() string     { return "mmap-reopen" }
func (*mmapReopen) Synopsis() string { return "maps, unmaps, closes, reopens, and remaps a file" }
func (*mmapReopen) Usage() string    { return "mmap-reopen --path=<file> --want=<prefix> [--copy-up]" }
func (m *mmapReopen) SetFlags(f *flag.FlagSet) {
	f.StringVar(&m.path, "path", "", "file to map")
	f.StringVar(&m.want, "want", "", "expected file prefix")
	f.BoolVar(&m.copyUp, "copy-up", false, "also copy up via O_RDWR write while mapped and remap afterwards")
}

func mustOK(op string, err error) {
	if err != nil {
		log.Fatalf("%s: %v", op, err)
	}
}

func mapReadAndRelease(path string, pageSize, flags int, want string, closeFirst bool) {
	fd, err := unix.Open(path, unix.O_RDONLY, 0)
	mustOK("open", err)
	data, err := unix.Mmap(fd, 0, pageSize, unix.PROT_READ, flags)
	mustOK("mmap", err)
	if closeFirst {
		mustOK("close", unix.Close(fd))
	}
	got := string(data[:len(want)])
	mustOK("munmap", unix.Munmap(data))
	if !closeFirst {
		mustOK("close", unix.Close(fd))
	}
	if got != want {
		log.Fatalf("flags=%#x closeFirst=%t read %q, want %q", flags, closeFirst, got, want)
	}
}

func (m *mmapReopen) Execute(ctx context.Context, f *flag.FlagSet, args ...any) subcommands.ExitStatus {
	pageSize := os.Getpagesize()
	if m.path == "" || m.want == "" || len(m.want) > pageSize {
		return subcommands.ExitUsageError
	}
	var st unix.Stat_t
	mustOK("stat", unix.Stat(m.path, &st))
	for _, flags := range []int{unix.MAP_SHARED, unix.MAP_PRIVATE} {
		for _, closeFirst := range []bool{false, true} {
			for range 2 {
				mapReadAndRelease(m.path, pageSize, flags, m.want, closeFirst)
			}
		}
	}
	if m.copyUp {
		rfd, err := unix.Open(m.path, unix.O_RDONLY, 0)
		mustOK("open(O_RDONLY)", err)
		data, err := unix.Mmap(rfd, 0, pageSize, unix.PROT_READ, unix.MAP_SHARED)
		mustOK("mmap", err)
		if got := string(data[:len(m.want)]); got != m.want {
			log.Fatalf("before copy-up read %q, want %q", got, m.want)
		}
		wfd, err := unix.Open(m.path, unix.O_RDWR, 0)
		mustOK("open(O_RDWR)", err)
		const updated = "copied-up!"
		_, err = unix.Pwrite(wfd, []byte(updated), 0)
		mustOK("pwrite", err)
		mustOK("close(wfd)", unix.Close(wfd))
		mustOK("munmap", unix.Munmap(data))
		mustOK("close(rfd)", unix.Close(rfd))
		for range 2 {
			mapReadAndRelease(m.path, pageSize, unix.MAP_SHARED, updated, false)
		}
	}
	return subcommands.ExitSuccess
}
