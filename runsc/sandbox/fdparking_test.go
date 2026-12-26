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

package sandbox

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/gvisorbinaries"
)

// TestSlowLinkFiles checks which files of the network arguments the FD
// parking sidecar holds.
func TestSlowLinkFiles(t *testing.T) {
	files := make([]*os.File, 6)
	for i := range files {
		f, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatalf("cannot open %s: %v", os.DevNull, err)
		}
		defer f.Close()
		files[i] = f
	}
	for _, tc := range []struct {
		name string
		args sentryapi.CreateLinksAndRoutesArgs
		want parkedFDs
	}{
		{
			name: "no links",
		},
		{
			name: "channels of each link",
			args: sentryapi.CreateLinksAndRoutesArgs{
				FDBasedLinks: []sentryapi.FDBasedLink{{NumChannels: 2}, {NumChannels: 1}},
			},
			want: files[:3],
		},
		{
			name: "not proxy links",
			args: sentryapi.CreateLinksAndRoutesArgs{
				FDBasedLinks: []sentryapi.FDBasedLink{{NumChannels: 1, IsProxy: true}, {NumChannels: 2}},
			},
			want: files[1:3],
		},
		{
			name: "fewer files than channels",
			args: sentryapi.CreateLinksAndRoutesArgs{
				FDBasedLinks: []sentryapi.FDBasedLink{{NumChannels: 4}, {NumChannels: 4}},
			},
			want: files,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.args.Files = files
			if got := slowLinkFiles(&tc.args); !slices.Equal(got, tc.want) {
				t.Errorf("slowLinkFiles returned %v, expected %v", got, tc.want)
			}
		})
	}
}

const (
	// roleFDParking, as childRoleEnv, makes the test binary record its arguments
	// and then become the FD parking sidecar.
	roleFDParking = "fd-parking"

	// childArgsFileEnv is the path of the FIFO that gets the arguments.
	childArgsFileEnv = "SANDBOX_TEST_CHILD_ARGS_FILE"

	// childFDParkingEnv is the path of the sidecar binary.
	childFDParkingEnv = "SANDBOX_TEST_CHILD_FD_PARKING"
)

func init() {
	if os.Getenv(childRoleEnv) == roleFDParking {
		runFDParking()
	}
}

// runFDParking writes the arguments of this process to a FIFO, and then
// replaces this process with the sidecar. The exec closes the FIFO.
func runFDParking() {
	args, err := os.OpenFile(os.Getenv(childArgsFileEnv), os.O_WRONLY, 0)
	if err != nil {
		childFatalf("opening the arguments FIFO: %v", err)
	}
	if _, err := args.WriteString(strings.Join(os.Args, "\x00")); err != nil {
		childFatalf("writing the arguments: %v", err)
	}
	err = syscall.Exec(os.Getenv(childFDParkingEnv), os.Args, nil)
	childFatalf("starting the sidecar: %v", err)
}

// sidecarsOf returns the PIDs of the processes other than this one whose FD 3
// is a pidfd of the process `pid`.
func sidecarsOf(t *testing.T, pid int) []string {
	t.Helper()
	infos, err := filepath.Glob("/proc/[0-9]*/fdinfo/3")
	if err != nil {
		t.Fatalf("cannot list processes: %v", err)
	}
	var pids []string
	for _, info := range infos {
		data, err := os.ReadFile(info)
		if err != nil || !strings.Contains(string(data), fmt.Sprintf("\nPid:\t%d\n", pid)) {
			continue
		}
		if sidecar := filepath.Base(filepath.Dir(filepath.Dir(info))); sidecar != strconv.Itoa(os.Getpid()) {
			pids = append(pids, sidecar)
		}
	}
	return pids
}

// waitOtherEndClosed waits until the other end of `socket` is closed.
func waitOtherEndClosed(t *testing.T, socket *os.File) {
	t.Helper()
	fds := []unix.PollFd{{Fd: int32(socket.Fd())}}
	for {
		_, err := unix.Poll(fds, -1)
		if err == unix.EINTR {
			continue
		}
		if err != nil || fds[0].Revents != unix.POLLHUP {
			t.Errorf("poll of the socket returned events %#x (error: %v), expected POLLHUP", fds[0].Revents, err)
		}
		return
	}
}

// TestStartFDParking checks that the sidecar that `startFDParking` starts
// holds the given files until the sandbox process has exited, and that its
// predicates describe the files that the Sentry sends on the returned socket.
func TestStartFDParking(t *testing.T) {
	path, err := testutil.FindFile("runsc/fdparking/runsc-fd-parking")
	if err != nil {
		t.Fatalf("cannot find the sidecar binary: %v", err)
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatalf("cannot resolve the sidecar binary: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(exe, filepath.Join(os.Getenv("GVISOR_SIDECAR_BINARIES_DIR"), gvisorbinaries.FDParking.Name)); err != nil && !errors.Is(err, os.ErrExist) {
		t.Fatalf("cannot add the sidecar binary: %v", err)
	}
	defer func() { fdParkingTestEnv = nil }()
	const (
		vm            = "anon_inode:kvm-vm"
		idleCapDevice = "/dev/cpu_dma_latency"
	)
	for _, tc := range []struct {
		name           string
		platform       string
		files          int
		idleCap        bool
		wantPredicates []string
	}{
		{name: "platform parks FDs and link files", platform: "kvm", files: 12, wantPredicates: []string{vm, vm}},
		{name: "platform parks FDs", platform: "kvm", wantPredicates: []string{vm, vm}},
		{name: "link files", platform: "systrap", files: 2},
		{name: "CPU idle state cap", platform: "systrap", idleCap: true, wantPredicates: []string{idleCapDevice}},
		{name: "platform parks FDs and CPU idle state cap", platform: "kvm", idleCap: true, wantPredicates: []string{vm, vm, idleCapDevice}},
		{name: "nothing to park", platform: "systrap"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldCap := cpuIdleStateCapEnabled
			defer func() { cpuIdleStateCapEnabled = oldCap }()
			cpuIdleStateCapEnabled = func(*specs.Spec, *config.Config) bool { return tc.idleCap }

			sbx := exec.Command("sleep", "1000")
			if err := sbx.Start(); err != nil {
				t.Fatalf("cannot start sandbox stand-in: %v", err)
			}
			defer func() {
				sbx.Process.Kill()
				sbx.Wait()
			}()
			s := &Sandbox{}
			s.Pid.Store(sbx.Process.Pid)

			// The read ends see EOF once nothing holds the write ends.
			pipe := func() (r, w *os.File) {
				r, w, err := os.Pipe()
				if err != nil {
					t.Fatalf("cannot create pipe: %v", err)
				}
				t.Cleanup(func() {
					r.Close()
					w.Close()
				})
				return r, w
			}
			var held []*os.File
			var files parkedFDs
			for range tc.files {
				r, w := pipe()
				held = append(held, r)
				files = append(files, w)
			}
			argsFile := makeFIFO(t)
			fdParkingTestEnv = []string{
				childRoleEnv + "=" + roleFDParking,
				childArgsFileEnv + "=" + argsFile,
				childFDParkingEnv + "=" + path,
			}
			socket, wait := s.startFDParking(&config.Config{Platform: tc.platform}, &specs.Spec{}, files)
			wait()
			for _, f := range files {
				f.Close()
			}
			if socket != nil {
				defer socket.Close()
			}
			if got, want := socket != nil, len(tc.wantPredicates) > 0; got != want {
				t.Fatalf("startFDParking returned a socket: %t, expected %t", got, want)
			}
			sidecars := sidecarsOf(t, sbx.Process.Pid)
			if tc.files == 0 && len(tc.wantPredicates) == 0 {
				if len(sidecars) != 0 {
					t.Fatalf("sandbox has sidecars %v, expected none", sidecars)
				}
				return
			}
			if len(sidecars) != 1 {
				t.Fatalf("sandbox has %d sidecars (%v), expected 1", len(sidecars), sidecars)
			}
			args, err := os.ReadFile(argsFile) // Returns once the sidecar runs.
			if err != nil {
				t.Fatalf("cannot read sidecar arguments: %v", err)
			}
			wantArgs := append([]string{"runsc-fd-parking", strconv.Itoa(tc.files)}, tc.wantPredicates...)
			if got := strings.Split(string(args), "\x00"); !slices.Equal(got, wantArgs) {
				t.Errorf("sidecar arguments are %q, expected %q", got, wantArgs)
			}
			if exe, err := os.Readlink(filepath.Join("/proc", sidecars[0], "exe")); err != nil || exe != path {
				t.Fatalf("sidecar runs %q (error: %v), expected %q", exe, err, path)
			}
			if socket != nil {
				if link, err := os.Readlink(filepath.Join("/proc", sidecars[0], "fd", "4")); err != nil || !strings.HasPrefix(link, "socket:[") {
					t.Errorf("FD 4 of the sidecar is %q (error: %v), expected a socket", link, err)
				}
				// Using pipe as a stand-in because it matches none of the predicates.
				r, w := pipe()
				if err := unix.Sendmsg(int(socket.Fd()), []byte{0}, unix.UnixRights(int(w.Fd())), nil, 0); err != nil {
					t.Fatalf("cannot send file: %v", err)
				}
				w.Close()
				if _, err := r.Read(make([]byte, 1)); err != io.EOF {
					t.Errorf("sent file that matches no predicate was not released: read error is %v, expected EOF", err)
				}
				waitOtherEndClosed(t, socket) // The sidecar and `startFDParking` close the other end.
			}
			for i, r := range held {
				fds := []unix.PollFd{{Fd: int32(r.Fd()), Events: unix.POLLIN}}
				if n, err := unix.Poll(fds, 0); n != 0 || err != nil {
					t.Errorf("file %d was released while the sandbox runs: poll returned (%d, %v), events %#x", i, n, err, fds[0].Revents)
				}
			}
			sbx.Process.Kill()
			sbx.Wait()
			for i, r := range held {
				if _, err := r.Read(make([]byte, 1)); err != io.EOF {
					t.Errorf("file %d was not released after the sandbox exited: read error is %v, expected EOF", i, err)
				}
			}
		})
	}
}

// TestStartFDParkingNoSidecar checks that `startFDParking` closes the
// sidecar's end of the socket when the sidecar does not start.
func TestStartFDParkingNoSidecar(t *testing.T) {
	oldCap := cpuIdleStateCapEnabled
	defer func() { cpuIdleStateCapEnabled = oldCap }()
	cpuIdleStateCapEnabled = func(*specs.Spec, *config.Config) bool { return true }

	// A sandbox process that has exited: `startFDParking` cannot open it.
	sbx := exec.Command("true")
	if err := sbx.Run(); err != nil {
		t.Fatalf("cannot run sandbox stand-in: %v", err)
	}
	s := &Sandbox{}
	s.Pid.Store(sbx.Process.Pid)
	socket, wait := s.startFDParking(&config.Config{Platform: "systrap"}, &specs.Spec{}, nil)
	wait()
	if socket == nil {
		t.Fatalf("startFDParking returned no socket")
	}
	defer socket.Close()
	waitOtherEndClosed(t, socket)
}
