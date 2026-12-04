// Copyright 2022 The gVisor Authors.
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

// Package donation tracks files that are being donated to a child process and
// using flags to notified the child process where the FDs are.
package donation

import (
	"fmt"
	"os"
	"os/exec"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/runsc/specutils"
)

// LogDonations logs the FDs we are donating in the command.
func LogDonations(cmd *exec.Cmd) {
	for i, f := range cmd.ExtraFiles {
		log.Debugf("Donating FD %d: %q", i+3, f.Name())
	}
}

// Agency keeps track of files that need to be donated to a child process.
type Agency struct {
	donations    []donation
	closePending []*os.File
}

type donation struct {
	flag  string
	files []*os.File
}

// Donate sets up the given files to be donated to another process. The FD
// in which the new file will appear in the child process is added as a flag to
// the child process, e.g. --flag=3. In case the file is nil, -1 is used for the
// flag value and no file is donated to the next process.
func (f *Agency) Donate(flag string, files ...*os.File) {
	f.donations = append(f.donations, donation{flag: flag, files: files})
}

// DonateAndClose does the same as Donate, but takes ownership of the files
// passed in.
func (f *Agency) DonateAndClose(flag string, files ...*os.File) {
	f.Donate(flag, files...)
	f.closePending = append(f.closePending, files...)
}

// DonateLogFile is similar to DonateAndClose but handles the opening of
// the file using specutils.OpenLogFile() for convenience. It's a noop, if
// path is empty.
func (f *Agency) DonateLogFile(flag, logPattern string, flags int, opts log.FileOpts) error {
	if len(logPattern) == 0 {
		return nil
	}
	file, err := log.OpenFile(logPattern, flags, opts)
	if err != nil {
		return err
	}
	f.DonateAndClose(flag, file)
	return nil
}

// DonateDebugLogFile is similar to DonateAndClose but handles the opening of
// the file using specutils.OpenDebugLogFile() for convenience. It's a noop, if
// path is empty.
func (f *Agency) DonateDebugLogFile(flag, logPattern string, opts log.FileOpts) error {
	if len(logPattern) == 0 {
		return nil
	}
	file, err := specutils.OpenDebugLogFile(logPattern, opts)
	if err != nil {
		return err
	}
	f.DonateAndClose(flag, file)
	return nil
}

// OpenInputFile opens an existing regular read-only input file not on a
// kernel-control filesystem using flags.
func OpenInputFile(path string, flags int) (*os.File, error) {
	if flags&(unix.O_WRONLY|unix.O_RDWR|unix.O_CREAT|unix.O_TRUNC|unix.O_APPEND|unix.O_PATH) != 0 {
		return nil, fmt.Errorf("opening %q: invalid input file flags %#x", path, flags)
	}
	// Probe with O_PATH first so device or kernel-FS open() callbacks do not run.
	probeFlags := unix.O_PATH | unix.O_CLOEXEC | (flags & unix.O_NOFOLLOW)
	var (
		probeFD int
		err     error
	)
	for {
		probeFD, err = unix.Open(path, probeFlags, 0)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("opening %q: %w", path, err)
	}
	err = validateInputFD(probeFD, flags)
	_ = unix.Close(probeFD)
	if err != nil {
		return nil, fmt.Errorf("opening %q: %w", path, err)
	}

	file, err := os.OpenFile(path, flags|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("opening %q: %w", path, err)
	}
	if err := validateInputFD(int(file.Fd()), flags); err != nil {
		file.Close()
		return nil, fmt.Errorf("opening %q: %w", path, err)
	}
	if flags&unix.O_NONBLOCK == 0 {
		if _, err := unix.FcntlInt(file.Fd(), unix.F_SETFL, flags); err != nil {
			file.Close()
			return nil, fmt.Errorf("clearing O_NONBLOCK on %q: %w", path, err)
		}
	}
	return file, nil
}

func validateInputFD(fd int, flags int) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		return log.ValidateFS(fd)
	case unix.S_IFLNK:
		if flags&unix.O_NOFOLLOW != 0 {
			return unix.ELOOP
		}
	}
	return fmt.Errorf("not a regular file")
}

// DonateInputFile is similar to DonateAndClose but opens path with
// OpenInputFile. It is a no-op if path is empty.
func (f *Agency) DonateInputFile(flag, path string, flags int) error {
	if len(path) == 0 {
		return nil
	}
	file, err := OpenInputFile(path, flags)
	if err != nil {
		return err
	}
	f.DonateAndClose(flag, file)
	return nil
}

// Transfer sets up all files and flags to cmd. It can be called multiple times
// to partially transfer files to cmd.
func (f *Agency) Transfer(cmd *exec.Cmd, nextFD int) int {
	for _, d := range f.donations {
		for _, file := range d.files {
			fd := -1
			if file != nil {
				cmd.ExtraFiles = append(cmd.ExtraFiles, file)
				fd = nextFD
				nextFD++
			}
			cmd.Args = append(cmd.Args, fmt.Sprintf("--%s=%d", d.flag, fd))
		}
	}
	// Reset donations made so far in case more transfers are needed.
	f.donations = nil
	return nextFD
}

// DonateAndTransferCustomFiles sets up the flags for passing file descriptors from the
// host to the sandbox. Making use of the agency is not necessary,
func DonateAndTransferCustomFiles(cmd *exec.Cmd, nextFD int, files map[int]*os.File) int {
	for fd, file := range files {
		cmd.Args = append(cmd.Args, fmt.Sprintf("--pass-fd=%d:%d", nextFD, fd))
		cmd.ExtraFiles = append(cmd.ExtraFiles, file)
		nextFD++
	}
	return nextFD
}

// Close closes any files the agency has taken ownership over.
func (f *Agency) Close() {
	for _, file := range f.closePending {
		if file != nil {
			_ = file.Close()
		}
	}
	f.closePending = nil
}
