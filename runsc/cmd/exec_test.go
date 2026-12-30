// Copyright 2018 The gVisor Authors.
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

package cmd

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/bpf"
	"gvisor.dev/gvisor/pkg/sentry/control/controlapi"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/specutils"
)

func TestUser(t *testing.T) {
	testCases := []struct {
		input   string
		want    user
		wantErr error
	}{
		{input: "0", want: user{kuid: 0, kuidSet: true, kgid: 0, kgidSet: false}},
		{input: "7", want: user{kuid: 7, kuidSet: true, kgid: 0, kgidSet: false}},
		{input: "49:343", want: user{kuid: 49, kuidSet: true, kgid: 343, kgidSet: true}},
		{input: "0:2401", want: user{kuid: 0, kuidSet: true, kgid: 2401, kgidSet: true}},
		{input: "4294967294:4294967294", want: user{kuid: 4294967294, kuidSet: true, kgid: 4294967294, kgidSet: true}},
		{input: "-1", wantErr: strconv.ErrSyntax},
		{input: "0:-1", wantErr: strconv.ErrSyntax},
		{input: "4294967296", wantErr: strconv.ErrRange},
		{input: "0:4294967296", wantErr: strconv.ErrRange},
		{input: "", wantErr: strconv.ErrSyntax},
		{input: "foo", wantErr: strconv.ErrSyntax},
		{input: ":123", wantErr: strconv.ErrSyntax},
		{input: "1:2:3", wantErr: strconv.ErrSyntax},
	}

	for _, tc := range testCases {
		var u user
		err := u.Set(tc.input)
		if !errors.Is(err, tc.wantErr) {
			t.Errorf("user.Set(%q): got error %v, want %v", tc.input, err, tc.wantErr)
		} else if err == nil && u != tc.want {
			t.Errorf("user.Set(%s): got %+v, but wanted %+v", tc.input, u, tc.want)
		}
	}
}

func TestCLIArgs(t *testing.T) {
	testCases := []struct {
		name     string
		ex       Exec
		spec     specs.Process
		argv     []string
		expected controlapi.ExecArgs
		wantErr  error
	}{
		{
			name: "spec used by default",
			ex:   Exec{},
			spec: specs.Process{
				User:         specs.User{UID: 2, GID: 2, AdditionalGids: []uint32{1, 2, 3}},
				Capabilities: &specs.LinuxCapabilities{Bounding: []string{"CAP_DAC_OVERRIDE"}, Inheritable: []string{"CAP_DAC_OVERRIDE"}},
				Cwd:          "/foo/bar",
				Env:          []string{"FOO=bar"},
			},
			argv: []string{"ls", "/"},
			expected: controlapi.ExecArgs{
				Argv:             []string{"ls", "/"},
				Envv:             []string{"FOO=bar"},
				WorkingDirectory: "/foo/bar",
				KUID:             2,
				KGID:             2,
				ExtraKGIDs:       []auth.KGID{1, 2, 3},
				Capabilities: &auth.TaskCapabilities{
					BoundingCaps:    auth.CapabilitySetOf(linux.CAP_DAC_OVERRIDE),
					InheritableCaps: auth.CapabilitySetOf(linux.CAP_DAC_OVERRIDE),
				},
				SupportTTYs: true,
			},
		},
		{
			name: "spec overridden by CLI",
			ex: Exec{
				cwd:        "/baz",
				user:       user{kuid: 4, kuidSet: true, kgid: 4, kgidSet: true},
				extraKGIDs: []string{"4", "5", "6", "4294967294"},
				caps:       []string{"CAP_DAC_READ_SEARCH"},
				env:        []string{"BAZ=new", "XYZ=xyz,BAZ=new"},
			},
			spec: specs.Process{
				User:         specs.User{UID: 2, GID: 2, AdditionalGids: []uint32{1, 2, 3}},
				Capabilities: &specs.LinuxCapabilities{Bounding: []string{"CAP_DAC_OVERRIDE"}, Inheritable: []string{"CAP_DAC_OVERRIDE"}},
				Cwd:          "/foo/bar",
				Env:          []string{"FOO=bar"},
			},
			argv: []string{"ls", "/"},
			expected: controlapi.ExecArgs{
				Argv:             []string{"ls", "/"},
				Envv:             []string{"FOO=bar", "BAZ=new", "XYZ=xyz,BAZ=new"},
				WorkingDirectory: "/baz",
				KUID:             4,
				KGID:             4,
				ExtraKGIDs:       []auth.KGID{1, 2, 3, 4, 5, 6, 4294967294},
				Capabilities: &auth.TaskCapabilities{
					BoundingCaps:    auth.CapabilitySetOfMany([]linux.Capability{linux.CAP_DAC_OVERRIDE, linux.CAP_DAC_READ_SEARCH}),
					EffectiveCaps:   auth.CapabilitySetOfMany([]linux.Capability{linux.CAP_DAC_READ_SEARCH}),
					PermittedCaps:   auth.CapabilitySetOfMany([]linux.Capability{linux.CAP_DAC_READ_SEARCH}),
					InheritableCaps: auth.CapabilitySetOfMany([]linux.Capability{linux.CAP_DAC_OVERRIDE}),
					AmbientCaps:     auth.CapabilitySetOf(linux.CAP_DAC_READ_SEARCH),
				},
				SupportTTYs: true,
			},
		},
		{
			name:    "negative supplementary GID",
			ex:      Exec{extraKGIDs: []string{"-1"}},
			wantErr: strconv.ErrSyntax,
		},
		{
			name:    "supplementary GID exceeds uint32",
			ex:      Exec{extraKGIDs: []string{"4294967296"}},
			wantErr: strconv.ErrRange,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e, err := tc.ex.argsFromCLI(&tc.spec, tc.argv, true)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("argsFromCLI(%+v): got error %v, want %v", tc.ex, err, tc.wantErr)
			}
			if err != nil {
				return
			}
			if diff := cmp.Diff(*e, tc.expected, cmpopts.IgnoreUnexported(os.File{})); diff != "" {
				t.Errorf("argsFromCLI(%+v): diff (+want -got):\n%s", tc.ex, diff)
			}
		})
	}
}

func TestJSONArgs(t *testing.T) {
	testCases := []struct {
		name     string
		ex       Exec
		spec     specs.Process
		p        specs.Process
		expected controlapi.ExecArgs
	}{
		{
			name: "flags overridden by process file",
			ex: Exec{
				cwd:         "/baz/quux",
				user:        user{kuid: 1, kgid: 1},
				extraKGIDs:  []string{"4", "5", "6"},
				caps:        []string{"CAP_SETGID"},
				processPath: "/bin/foo",
			},
			spec: specs.Process{
				Capabilities: &specs.LinuxCapabilities{Bounding: []string{"CAP_DAC_READ_SEARCH"}},
			},
			p: specs.Process{
				User: specs.User{UID: 0, GID: 0, AdditionalGids: []uint32{1, 2, 3}},
				Args: []string{"ls", "/"},
				Cwd:  "/foo/bar",
				Capabilities: &specs.LinuxCapabilities{
					Bounding:    []string{"CAP_DAC_OVERRIDE"},
					Effective:   []string{"CAP_DAC_OVERRIDE"},
					Inheritable: []string{"CAP_DAC_OVERRIDE"},
					Permitted:   []string{"CAP_DAC_OVERRIDE"},
				},
			},
			expected: controlapi.ExecArgs{
				Argv:             []string{"ls", "/"},
				WorkingDirectory: "/foo/bar",
				KUID:             0,
				KGID:             0,
				ExtraKGIDs:       []auth.KGID{1, 2, 3},
				Capabilities: &auth.TaskCapabilities{
					BoundingCaps:    auth.CapabilitySetOf(linux.CAP_DAC_OVERRIDE),
					EffectiveCaps:   auth.CapabilitySetOf(linux.CAP_DAC_OVERRIDE),
					InheritableCaps: auth.CapabilitySetOf(linux.CAP_DAC_OVERRIDE),
					PermittedCaps:   auth.CapabilitySetOf(linux.CAP_DAC_OVERRIDE),
				},
				SupportTTYs: true,
			},
		},
		{
			name: "capabilities fallback to spec",
			ex:   Exec{},
			spec: specs.Process{
				Capabilities: &specs.LinuxCapabilities{
					Bounding: []string{"CAP_DAC_READ_SEARCH"}},
			},
			p: specs.Process{
				User: specs.User{UID: 0, GID: 0},
				Args: []string{"ls", "/"},
				Cwd:  "/foo/bar",
				// Does not specify capabilities.
			},
			expected: controlapi.ExecArgs{
				Argv:             []string{"ls", "/"},
				WorkingDirectory: "/foo/bar",
				KUID:             0,
				KGID:             0,
				ExtraKGIDs:       []auth.KGID{},
				Capabilities: &auth.TaskCapabilities{
					BoundingCaps: auth.CapabilitySetOf(linux.CAP_DAC_READ_SEARCH),
				},
				SupportTTYs: true,
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e, err := argsFromProcess(&tc.spec, &tc.p, true)
			if err != nil {
				t.Errorf("argsFromProcess(%+v): got error: %+v", tc.p, err)
				return
			}
			if diff := cmp.Diff(*e, tc.expected, cmpopts.IgnoreUnexported(os.File{})); diff != "" {
				t.Errorf("argsFromProcess(%+v): diff (+want -got):\n%s", tc.p, diff)
			}
		})
	}
}

// TestSeccompFDs checks which --seccomp-fd descriptors runsc exec accepts, and
// that it reads and closes them.
func TestSeccompFDs(t *testing.T) {
	// inherited returns a descriptor that reads data and is not
	// close-on-exec, like a descriptor that runsc inherits.
	inherited := func(data string) int {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("pipe: %v", err)
		}
		defer r.Close()
		if _, err := w.WriteString(data); err != nil {
			t.Fatalf("write: %v", err)
		}
		w.Close()
		fd, err := unix.Dup(int(r.Fd()))
		if err != nil {
			t.Fatalf("dup: %v", err)
		}
		return fd
	}
	first, second := inherited("first"), inherited("second")
	closeOnExec, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	defer closeOnExec.Close()
	defer w.Close()

	for _, tc := range []struct {
		name        string
		ex          Exec
		errContains string
	}{
		{name: "NotANumber", ex: Exec{seccompFDs: stringSlice{"abc"}, execFD: -1}, errContains: `invalid --seccomp-fd "abc"`},
		{name: "Negative", ex: Exec{seccompFDs: stringSlice{"-1"}, execFD: -1}, errContains: `invalid --seccomp-fd "-1"`},
		{
			// Without a 32-bit limit, this would be descriptor 1 for the kernel.
			name:        "TooLarge",
			ex:          Exec{seccompFDs: stringSlice{strconv.FormatInt(1<<32+1, 10)}, execFD: -1},
			errContains: `invalid --seccomp-fd "4294967297"`,
		},
		{name: "Stdio", ex: Exec{seccompFDs: stringSlice{"0"}, execFD: -1}, errContains: "stdio descriptor"},
		{name: "Repeated", ex: Exec{seccompFDs: stringSlice{strconv.Itoa(first), strconv.Itoa(first)}, execFD: -1}, errContains: "another flag uses it"},
		{name: "ExecFD", ex: Exec{seccompFDs: stringSlice{strconv.Itoa(first)}, execFD: first}, errContains: "another flag uses it"},
		{
			name:        "PassFD",
			ex:          Exec{seccompFDs: stringSlice{strconv.Itoa(first)}, execFD: -1, passFDs: []sentryapi.FDMapping{{Host: first, Guest: 3}}},
			errContains: "another flag uses it",
		},
		{name: "CloseOnExec", ex: Exec{seccompFDs: stringSlice{strconv.Itoa(int(closeOnExec.Fd()))}, execFD: -1}, errContains: "bad file descriptor"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.ex.parseSeccompFDs()
			if err == nil || !strings.Contains(err.Error(), tc.errContains) {
				t.Errorf("parseSeccompFDs() = %v, want error containing %q", err, tc.errContains)
			}
		})
	}

	zero, err := unix.Open("/dev/zero", unix.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := readSeccompFilters([]int{zero}); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("readSeccompFilters(/dev/zero) = %v, want error containing %q", err, "larger than")
	}

	ex := Exec{seccompFDs: stringSlice{strconv.Itoa(first), strconv.Itoa(second)}, execFD: -1}
	fds, err := ex.parseSeccompFDs()
	if err != nil {
		t.Fatalf("parseSeccompFDs() failed: %v", err)
	}
	filters, err := readSeccompFilters(fds)
	if err != nil {
		t.Fatalf("readSeccompFilters() failed: %v", err)
	}
	if diff := cmp.Diff([][]byte{[]byte("first"), []byte("second")}, filters); diff != "" {
		t.Errorf("filters mismatch (-want +got):\n%s", diff)
	}
	for _, fd := range fds {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
			t.Errorf("fd %d is still open", fd)
		}
	}
}

// TestExecSeccompFDCLI checks that `runsc exec --seccomp-fd` installs the
// filters, also with --detach, where a child runsc exec reads them.
func TestExecSeccompFDCLI(t *testing.T) {
	conf := testutil.TestConfig(t)
	spec := testutil.NewSpecWithArgs("/bin/sleep", "10000")
	_, bundle, cleanup, err := testutil.SetupContainer(spec, conf)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	id := testutil.RandomContainerID()
	command := func(files []*os.File, args ...string) *exec.Cmd {
		cmd := exec.Command(specutils.ExePath, append(conf.ToFlags(), args...)...)
		cmd.ExtraFiles = files
		return cmd
	}
	// Detached containers retain stdio, so do not use output pipes whose EOF
	// would wait for the container to exit.
	run := command(nil, "run", "--detach", "--bundle", bundle, id)
	run.Stdout, run.Stderr = os.Stdout, os.Stderr
	if err := run.Run(); err != nil {
		t.Fatalf("runsc run: %v", err)
	}
	defer func() {
		if out, err := command(nil, "delete", "--force", id).CombinedOutput(); err != nil {
			t.Errorf("deleting container: %v\n%s", err, out)
		}
	}()
	filterFile := func(program []byte) *os.File {
		t.Helper()
		f, err := os.CreateTemp(t.TempDir(), "filter")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		if _, err := f.Write(program); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Seek(0, 0); err != nil {
			t.Fatal(err)
		}
		return f
	}
	allow := bpf.ToBytecode([]bpf.Instruction{bpf.Stmt(bpf.Ret|bpf.K, uint32(linux.SECCOMP_RET_ALLOW))})
	badOpcode := bpf.ToBytecode([]bpf.Instruction{bpf.RawInstruction(0xffff, 0, 0, 0)})

	for _, tc := range []struct {
		name        string
		flags       []string
		programs    [][]byte
		want        []string
		errContains string
	}{
		{
			name:     "Filters",
			flags:    []string{"--seccomp-fd=3", "--seccomp-fd=4"},
			programs: [][]byte{allow, allow},
			want:     []string{"NoNewPrivs:\t1\n", "Seccomp:\t2\n"},
		},
		{
			name:     "Detach",
			flags:    []string{"--detach", "--seccomp-fd=3"},
			programs: [][]byte{allow},
			want:     []string{"NoNewPrivs:\t1\n", "Seccomp:\t2\n"},
		},
		{
			name:        "InvalidFilter",
			flags:       []string{"--seccomp-fd=3"},
			programs:    [][]byte{badOpcode},
			errContains: "invalid BPF program",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var files []*os.File
			for _, p := range tc.programs {
				files = append(files, filterFile(p))
			}
			args := append(append([]string{"exec"}, tc.flags...), id, "/bin/cat", "/proc/self/status")
			out, err := command(files, args...).CombinedOutput()
			if tc.errContains != "" {
				if err == nil || !strings.Contains(string(out), tc.errContains) {
					t.Fatalf("runsc %v: got error %v, output %q; want an error with %q", args, err, out, tc.errContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("runsc %v: %v\n%s", args, err, out)
			}
			for _, want := range tc.want {
				if !strings.Contains(string(out), want) {
					t.Errorf("runsc %v: output %q does not contain %q", args, out, want)
				}
			}
		})
	}
}
