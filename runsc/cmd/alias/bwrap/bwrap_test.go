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

package bwrap

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/sandboxexec/sandbox"
)

// sudoUID and sudoGID are pinned into SUDO_UID and SUDO_GID so that the
// mappings --unshare-user produces are deterministic.
const (
	sudoUID = 4242
	sudoGID = 4343
)

// permsPtr returns a pointer to perms, for sandbox.Mount.Mode.
func permsPtr(perms uint32) *uint32 { return &perms }

// wantIDMappings returns the mappings bwrap is expected to build for an
// unshared user namespace that runs as containerID.
func wantIDMappings(containerID, hostID uint32) []specs.LinuxIDMapping {
	mappings := []specs.LinuxIDMapping{
		{ContainerID: containerID, HostID: hostID, Size: 1},
	}
	// Running as root, the gofer needs container 0 mapped to host 0 as well.
	if os.Getuid() == 0 && containerID != 0 {
		mappings = append(mappings, specs.LinuxIDMapping{ContainerID: 0, HostID: 0, Size: 1})
	}
	return mappings
}

// TestSandboxOptions checks the bubblewrap configuration is translated into
// the OCI specification the sandbox bindings build from it.
func TestSandboxOptions(t *testing.T) {
	t.Setenv("SUDO_UID", strconv.Itoa(sudoUID))
	t.Setenv("SUDO_GID", strconv.Itoa(sudoGID))

	// defaultMounts are the filesystems bwrap asks for in every sandbox, as
	// they appear in the specification.
	defaultMounts := []specs.Mount{
		{Type: "proc", Destination: "/proc"},
		{Type: "sysfs", Destination: "/sys"},
		{Type: "devtmpfs", Destination: "/dev"},
		{Type: "devpts", Destination: "/dev/pts"},
		{Type: "cgroupfs", Destination: "/sys/fs/cgroup"},
		{Type: "tmpfs", Destination: "/tmp"},
	}
	appendMounts := func(mounts ...[]specs.Mount) []specs.Mount {
		var result []specs.Mount
		for _, m := range mounts {
			result = append(result, m...)
		}
		return result
	}

	// The cfg has no supplied SRC spellings, so the working directory maps
	// through bind mounts by its path from getcwd(2), which has no symlinks.
	cwd, err := unix.Getwd()
	if err != nil {
		t.Fatalf("Failed to get current working directory: %v", err)
	}
	tests := []struct {
		name        string
		cfg         *bwrapConfig
		wantSpec    specs.Spec
		errContains string
	}{
		{
			name: "WithRootMount",
			cfg: &bwrapConfig{
				Env: os.Environ(),
				UID: -1,
				GID: -1,
				Mounts: []sandbox.Mount{
					{Type: sandbox.MountTypeBind, Source: "/src1", Destination: "/dst1"},
					{Type: sandbox.MountTypeBind, Source: "/", Destination: "/", ReadOnly: true, Recursive: true, Private: true, NoSuid: true, NoDev: true},
					{Type: sandbox.MountTypeTmpfs, Destination: "/tmp"},
				},
				UnshareNet: true,
				Args:       []string{"/bin/bash"},
			},
			wantSpec: specs.Spec{
				Root: &specs.Root{Path: "/", Readonly: true},
				// As `/` is binded, the cwd is picked as the container CWD.
				Process: &specs.Process{Cwd: cwd},
				Mounts: appendMounts(
					defaultMounts,
					[]specs.Mount{{
						Type:        "bind",
						Source:      "/src1",
						Destination: "/dst1",
					}},
					[]specs.Mount{{
						Type:        "bind",
						Source:      "/",
						Destination: "/",
						Options:     []string{"rbind", "rprivate", "nosuid", "nodev", "ro"},
					}},
					[]specs.Mount{{Type: "tmpfs", Destination: "/tmp"}},
				),
				Linux: &specs.Linux{},
			},
		},
		{
			name: "NoMountsNoNetNS",
			cfg: &bwrapConfig{
				Env:  os.Environ(),
				UID:  -1,
				GID:  -1,
				Args: []string{"ls"},
			},
			wantSpec: specs.Spec{
				// No root mount, so the sandbox gets an empty root directory.
				Root:    &specs.Root{Path: "rootfs"},
				Process: &specs.Process{Cwd: "/"},
				Mounts: appendMounts(
					[]specs.Mount{{Type: "tmpfs", Destination: "/"}},
					defaultMounts,
				),
				Linux: &specs.Linux{},
			},
		},
		{
			name: "UnshareUserWithUIDAndGID",
			cfg: &bwrapConfig{
				Env:         os.Environ(),
				UID:         1234,
				GID:         5678,
				UnshareUser: true,
				Args:        []string{"id"},
			},
			wantSpec: specs.Spec{
				Root:    &specs.Root{Path: "rootfs"},
				Process: &specs.Process{Cwd: "/", User: specs.User{UID: 1234, GID: 5678}},
				Mounts: appendMounts(
					[]specs.Mount{{Type: "tmpfs", Destination: "/"}},
					defaultMounts,
				),
				Linux: &specs.Linux{
					Namespaces:  []specs.LinuxNamespace{{Type: specs.UserNamespace}},
					UIDMappings: wantIDMappings(1234, sudoUID),
					GIDMappings: wantIDMappings(5678, sudoGID),
				},
			},
		},
		{
			name: "UIDWithoutUnshareUser",
			cfg: &bwrapConfig{
				Env:  os.Environ(),
				UID:  1000,
				GID:  -1,
				Args: []string{"ls"},
			},
			errContains: "--uid requires --unshare-user",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.cfg.runscConfig = &config.Config{}
			opts, err := tc.cfg.prepareSandbox()
			if tc.errContains != "" {
				if err == nil {
					t.Fatalf("got nil, want error containing: %v", tc.errContains)
				}
				if !strings.Contains(err.Error(), tc.errContains) {
					t.Fatalf("got error %v, want error containing %v", err, tc.errContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("prepareSandbox failed: %v", err)
			}
			got, err := sandbox.DebugSpec(opts...)
			if err != nil {
				t.Fatalf("sandbox.DebugSpec failed: %v", err)
			}

			if got.Process.Capabilities == nil {
				t.Errorf("specification has no capabilities set")
			}
			if diff := cmp.Diff(got.Process.Env, tc.cfg.Env); diff != "" {
				t.Errorf("Environment mismatch (-got +want):\n%s", diff)
			}

			diff := cmp.Diff(got, &tc.wantSpec,
				cmpopts.IgnoreFields(specs.Process{}, "Capabilities", "Env", "Args"),
				cmpopts.IgnoreFields(specs.Spec{}, "Version"),
				cmpopts.SortSlices(func(a, b specs.LinuxNamespace) bool {
					if a.Type != b.Type {
						return a.Type < b.Type
					}
					return a.Path < b.Path
				}),
			)
			if diff != "" {
				t.Errorf("Specification mismatch (-got +want):\n%s", diff)
			}
		})
	}
}

// TestSandboxOptionsCheckFirst checks that prepareSandbox rejects bad
// options before it creates host directories.
func TestSandboxOptionsCheckFirst(t *testing.T) {
	for _, tc := range []struct {
		name        string
		args        []string
		errContains string
	}{
		{name: "UIDWithoutUnshareUser", args: []string{"--uid", "5"}, errContains: "requires --unshare-user"},
		{name: "UnknownCap", args: []string{"--cap-add", "BOGUS"}, errContains: "unknown cap"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hostDir := filepath.Join(t.TempDir(), "new")
			cfg, err := parseBwrapArgs(append(tc.args, "--bind", filepath.Dir(hostDir), "/mnt", "--dir", "/mnt/new", "true"))
			if err != nil {
				t.Fatal(err)
			}
			cfg.runscConfig = &config.Config{}
			if _, err := cfg.prepareSandbox(); err == nil || !strings.Contains(err.Error(), tc.errContains) {
				t.Fatalf("prepareSandbox() error = %v, want error containing %q", err, tc.errContains)
			}
			if _, err := os.Stat(hostDir); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("host directory after rejected options: got %v, want %v", err, os.ErrNotExist)
			}
		})
	}
}

func TestSandboxOptionsSudoIDs(t *testing.T) {
	for _, tc := range []struct {
		name    string
		env     map[string]string
		wantUID uint32
		wantGID uint32
		wantErr error
	}{
		{
			name:    "unset",
			wantUID: uint32(os.Getuid()),
			wantGID: uint32(os.Getgid()),
		},
		{
			name:    "sudo_user",
			env:     map[string]string{"SUDO_UID": "4242", "SUDO_GID": "4343"},
			wantUID: 4242,
			wantGID: 4343,
		},
		{
			name:    "plus_and_leading_zeros",
			env:     map[string]string{"SUDO_UID": "+0001", "SUDO_GID": "+0002"},
			wantUID: 1,
			wantGID: 2,
		},
		{
			name:    "largest_valid_id",
			env:     map[string]string{"SUDO_UID": "4294967294", "SUDO_GID": "4294967294"},
			wantUID: 4294967294,
			wantGID: 4294967294,
		},
		{name: "empty_uid", env: map[string]string{"SUDO_UID": ""}, wantErr: strconv.ErrSyntax},
		{name: "empty_gid", env: map[string]string{"SUDO_GID": ""}, wantErr: strconv.ErrSyntax},
		{name: "negative_uid", env: map[string]string{"SUDO_UID": "-1"}, wantErr: strconv.ErrRange},
		{name: "negative_gid", env: map[string]string{"SUDO_GID": "-1"}, wantErr: strconv.ErrRange},
		{name: "oversized_uid", env: map[string]string{"SUDO_UID": "4294967296"}, wantErr: strconv.ErrRange},
		{name: "oversized_gid", env: map[string]string{"SUDO_GID": "4294967296"}, wantErr: strconv.ErrRange},
		{name: "reserved_uid", env: map[string]string{"SUDO_UID": "4294967295"}, wantErr: strconv.ErrRange},
		{name: "reserved_gid", env: map[string]string{"SUDO_GID": "4294967295"}, wantErr: strconv.ErrRange},
		{name: "malformed_uid", env: map[string]string{"SUDO_UID": "not-an-id"}, wantErr: strconv.ErrSyntax},
		{name: "malformed_gid", env: map[string]string{"SUDO_GID": "not-an-id"}, wantErr: strconv.ErrSyntax},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, key := range []string{"SUDO_UID", "SUDO_GID"} {
				value, ok := tc.env[key]
				t.Setenv(key, value)
				if !ok {
					if err := os.Unsetenv(key); err != nil {
						t.Fatal(err)
					}
				}
			}
			cfg := &bwrapConfig{UnshareUser: true}
			hostDir := filepath.Join(t.TempDir(), "new")
			if tc.wantErr != nil {
				var err error
				cfg, err = parseBwrapArgs([]string{"--unshare-user", "--bind", filepath.Dir(hostDir), "/mnt", "--dir", "/mnt/new", "true"})
				if err != nil {
					t.Fatal(err)
				}
			}
			cfg.runscConfig = &config.Config{}
			opts, err := cfg.prepareSandbox()
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("prepareSandbox() error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				if _, err := os.Stat(hostDir); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("host directory after rejected IDs: got %v, want %v", err, os.ErrNotExist)
				}
				return
			}
			spec, err := sandbox.DebugSpec(opts...)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := spec.Linux.UIDMappings, wantIDMappings(0, tc.wantUID); !cmp.Equal(got, want) {
				t.Errorf("UID mappings = %v, want %v", got, want)
			}
			if got, want := spec.Linux.GIDMappings, wantIDMappings(0, tc.wantGID); !cmp.Equal(got, want) {
				t.Errorf("GID mappings = %v, want %v", got, want)
			}
		})
	}
}

func TestParseArgs(t *testing.T) {
	mntSrc, err := os.MkdirTemp("", "src")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	t.Cleanup(func() {
		os.RemoveAll(mntSrc)
	})

	tests := []struct {
		name        string
		args        []string
		wantArgs    []string
		errContains string
	}{
		{
			name:     "NoFlags",
			args:     []string{"bash"},
			wantArgs: []string{"bash"},
		},
		{
			name:     "WithFlags",
			args:     []string{"--unshare-net", "--chdir", "/tmp", "--bind", mntSrc, "dst", "bash"},
			wantArgs: []string{"bash"},
		},
		{
			name:     "WithDelimiter",
			args:     []string{"--unshare-net", "--", "bash", "--bash-args"},
			wantArgs: []string{"bash", "--bash-args"},
		},
		{
			name:        "UnknownFlag",
			args:        []string{"--unknown", "bash"},
			errContains: "Unknown option: --unknown",
		},
		{
			name:        "SingleDashFlag",
			args:        []string{"-u", "bash"},
			errContains: "Unknown option: -u",
		},
		{
			name:        "EmptyArgs",
			args:        []string{},
			errContains: "bwrap: no command specified",
		},
		{
			name:        "MissingArgs",
			args:        []string{""},
			errContains: "bwrap: no command specified",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parseBwrapArgs(tc.args)
			wantError := tc.errContains != ""
			if wantError {
				if err == nil {
					t.Fatalf("got nil, want error containing: %v", tc.errContains)
				}
				if !strings.Contains(err.Error(), tc.errContains) {
					t.Fatalf("got error %v, want error containing %v", err, tc.errContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}
			if len(cfg.Args) != len(tc.wantArgs) {
				t.Fatalf("Args length mismatch: got %v, want %v", len(cfg.Args), len(tc.wantArgs))
			}
			for i, arg := range cfg.Args {
				if arg != tc.wantArgs[i] {
					t.Fatalf("Args[%d] mismatch: got %v, want %v", i, arg, tc.wantArgs[i])
				}
			}
		})
	}
}

func TestSubDirPath(t *testing.T) {
	cfg := &bwrapConfig{}
	tests := []struct {
		parent string
		child  string
		want   string
		ok     bool
	}{
		// Standard
		{parent: "/a/b", child: "/a/b/c", want: "/a/b/c", ok: true},
		{parent: "/a/b", child: "/a/b", want: "/a/b", ok: true},
		{parent: "/a/b/c", child: "/a/b"},

		// Traps & Traversal
		{parent: "/app", child: "/app_backup/data"},                      // Substring, not a subpath
		{parent: "/a/b", child: "/a/b/../../c"},                          // Traverse outside of parent.
		{parent: "/a/b/../c", child: "/a/c/d", want: "/a/c/d", ok: true}, // Parent uses ..

		// Naming Edge Cases
		{parent: "/var", child: "/var/..a/file", want: "/var/..a/file", ok: true},   // Dir named ..a
		{parent: "/usr/...", child: "/usr/.../bin", want: "/usr/.../bin", ok: true}, // Dir named ...

		// Messy Formatting & Roots
		{parent: "/a///b/.", child: "/a////b/c", want: "/a/b/c", ok: true},           // Messy strings
		{parent: "/", child: "/opt/app", want: "/opt/app", ok: true},                 // Root to dir
		{parent: "/", child: "/", want: "/", ok: true},                               // Root to root
		{parent: ".", child: "testdir/file.txt", want: "testdir/file.txt", ok: true}, // Relative paths

		// Empty Cases
		{parent: "", child: "", ok: false},
		{parent: "", child: "test", ok: false},
		{parent: "/a/b", child: ""},
	}

	for _, test := range tests {
		got, ok := cfg.subDirPath(test.parent, test.child)
		if ok != test.ok || got != test.want {
			t.Errorf("cfg.subDirPath(%q, %q): got %q, %v; want %q, %v",
				test.parent, test.child, got, ok, test.want, test.ok)
		}
	}
}

// TestParseFlags tests the parsing of bwrap flags.
func TestParseFlags(t *testing.T) {
	// mntSrc is a host directory for bind mount sources. Bind mount sources
	// are resolved paths, so mntSrc has no symlinks.
	mntSrc, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// mntSrcFile is a regular file inside mntSrc.
	mntSrcFile := filepath.Join(mntSrc, "file")
	if err := os.WriteFile(mntSrcFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	// mntSrcDangling is a symlink inside mntSrc to a missing path.
	mntSrcDangling := filepath.Join(mntSrc, "dangling")
	if err := os.Symlink(filepath.Join(mntSrc, "missing"), mntSrcDangling); err != nil {
		t.Fatal(err)
	}
	// rootBind is the mount --ro-bind / / produces.
	rootBind := sandbox.Mount{Type: sandbox.MountTypeBind, Source: "/", Destination: "/", ReadOnly: true, Recursive: true, Private: true, NoSuid: true, NoDev: true}

	tests := []struct {
		name        string
		args        []string
		wantCfg     *bwrapConfig
		errContains string
	}{
		{
			name: "ClearEnv",
			args: []string{"--clearenv", "bash"},
			wantCfg: &bwrapConfig{
				Env:  []string{"PWD=/"},
				UID:  -1,
				GID:  -1,
				Args: []string{"bash"},
			},
		},
		{
			name: "SetEnv",
			args: []string{"--setenv", "FOO", "bar", "bash"},
			wantCfg: &bwrapConfig{
				Env:  append(os.Environ(), "FOO=bar"),
				UID:  -1,
				GID:  -1,
				Args: []string{"bash"},
			},
		},
		{
			name: "UnsetEnv",
			args: []string{"--unsetenv", "FOO", "bash"},
			wantCfg: &bwrapConfig{
				Env:      os.Environ(),
				UnsetEnv: []string{"FOO"},
				UID:      -1,
				GID:      -1,
				Args:     []string{"bash"},
			},
		},
		{
			name: "UnshareUser",
			args: []string{"--unshare-user", "bash"},
			wantCfg: &bwrapConfig{
				Env:         os.Environ(),
				UID:         -1,
				GID:         -1,
				UnshareUser: true,
				Args:        []string{"bash"},
			},
		},
		{
			name: "UID",
			args: []string{"--unshare-user", "--uid", "0", "--gid", "0", "bash"},
			wantCfg: &bwrapConfig{
				Env:         os.Environ(),
				UID:         0,
				GID:         0,
				UnshareUser: true,
				Args:        []string{"bash"},
			},
		},
		{
			name:        "Userns",
			args:        []string{"--userns", "3", "bash"},
			errContains: "--userns is currently not supported by runsc",
		},
		{
			name:        "ShareNet",
			args:        []string{"--share-net", "bash"},
			errContains: "--share-net is currently not supported by runsc",
		},
		{
			name: "UnshareIPC",
			args: []string{"--unshare-ipc", "bash"},
			wantCfg: &bwrapConfig{
				Env:  os.Environ(),
				UID:  -1,
				GID:  -1,
				Args: []string{"bash"},
			},
		},
		{
			name: "UnsharePID",
			args: []string{"--unshare-pid", "bash"},
			wantCfg: &bwrapConfig{
				Env:  os.Environ(),
				UID:  -1,
				GID:  -1,
				Args: []string{"bash"},
			},
		},
		{
			name: "UnshareUTS",
			args: []string{"--unshare-uts", "bash"},
			wantCfg: &bwrapConfig{
				Env:  os.Environ(),
				UID:  -1,
				GID:  -1,
				Args: []string{"bash"},
			},
		},
		{
			name: "NewSession",
			args: []string{"--new-session", "bash"},
			wantCfg: &bwrapConfig{
				Env:  os.Environ(),
				UID:  -1,
				GID:  -1,
				Args: []string{"bash"},
			},
		},
		{
			name: "DieWithParent",
			args: []string{"--die-with-parent", "bash"},
			wantCfg: &bwrapConfig{
				Env:  os.Environ(),
				UID:  -1,
				GID:  -1,
				Args: []string{"bash"},
			},
		},
		{
			name: "AsPID1",
			args: []string{"--as-pid-1", "bash"},
			wantCfg: &bwrapConfig{
				Env:    os.Environ(),
				UID:    -1,
				GID:    -1,
				AsPID1: true,
				Args:   []string{"bash"},
			},
		},
		{
			name: "ValidHostname",
			args: []string{"--hostname", "test-host", "bash"},
			wantCfg: &bwrapConfig{
				Env:      os.Environ(),
				UID:      -1,
				GID:      -1,
				Hostname: "test-host",
				Args:     []string{"bash"},
			},
		},
		{
			name:        "MissingHostname",
			args:        []string{"--hostname"},
			errContains: "--hostname takes 1 argument",
		},
		{
			name: "SingleProc",
			args: []string{"--proc", "/proc1", "bash"},
			wantCfg: &bwrapConfig{
				Env:  os.Environ(),
				UID:  -1,
				GID:  -1,
				Args: []string{"bash"},
				Mounts: []sandbox.Mount{
					{Type: sandbox.MountTypeProc, Destination: "/proc1"},
				},
			},
		},
		{
			name: "DeduplicatedProc",
			args: []string{"--proc", "/proc1", "--proc", "/proc1", "bash"},
			wantCfg: &bwrapConfig{
				Env:  os.Environ(),
				UID:  -1,
				GID:  -1,
				Args: []string{"bash"},
				Mounts: []sandbox.Mount{
					{Type: sandbox.MountTypeProc, Destination: "/proc1"},
				},
			},
		},
		{
			name: "MultipleProc",
			args: []string{"--proc", "/proc1", "--proc", "/proc2", "bash"},
			wantCfg: &bwrapConfig{
				Env:  os.Environ(),
				UID:  -1,
				GID:  -1,
				Args: []string{"bash"},
				Mounts: []sandbox.Mount{
					{Type: sandbox.MountTypeProc, Destination: "/proc1"},
					{Type: sandbox.MountTypeProc, Destination: "/proc2"},
				},
			},
		},
		{
			name: "Dev",
			args: []string{"--dev", "/dev1/", "bash"},
			wantCfg: &bwrapConfig{
				Env:  os.Environ(),
				UID:  -1,
				GID:  -1,
				Args: []string{"bash"},
				Mounts: []sandbox.Mount{
					{Type: sandbox.MountTypeDevtmpfs, Destination: "/dev1"},
					{Type: sandbox.MountTypeDevpts, Destination: "/dev1/pts"},
				},
			},
		},
		{
			name: "DeduplicatedDev",
			args: []string{"--dev", "/dev1", "--dev", "/dev1", "bash"},
			wantCfg: &bwrapConfig{
				Env:  os.Environ(),
				UID:  -1,
				GID:  -1,
				Args: []string{"bash"},
				Mounts: []sandbox.Mount{
					{Type: sandbox.MountTypeDevtmpfs, Destination: "/dev1"},
					{Type: sandbox.MountTypeDevpts, Destination: "/dev1/pts"},
				},
			},
		},
		{
			name:        "MissingDevArg",
			args:        []string{"--dev"},
			errContains: "--dev takes 1 argument",
		},
		{
			name: "CapDrop",
			args: []string{"--cap-drop", "all", "bash"},
			wantCfg: &bwrapConfig{
				Env:  os.Environ(),
				UID:  -1,
				GID:  -1,
				Args: []string{"bash"},
				CapOps: []*CapOp{
					{Type: CapOpDrop, Cap: "all"},
				},
			},
		},
		{
			name: "CapAddAndDrop",
			args: []string{"--cap-drop", "all", "--cap-add", "net_admin", "bash"},
			wantCfg: &bwrapConfig{
				Env:  os.Environ(),
				UID:  -1,
				GID:  -1,
				Args: []string{"bash"},
				CapOps: []*CapOp{
					{Type: CapOpDrop, Cap: "all"},
					{Type: CapOpAdd, Cap: "net_admin"},
				},
			},
		},
		{
			name:        "MissingCapAddArg",
			args:        []string{"--cap-add"},
			errContains: "--cap-add takes 1 argument",
		},
		{
			name:        "MissingCapDropArg",
			args:        []string{"--cap-drop"},
			errContains: "--cap-drop takes 1 argument",
		},
		{
			name: "Argv0",
			args: []string{"--argv0", "custom-sh", "bash"},
			wantCfg: &bwrapConfig{
				Env:   os.Environ(),
				UID:   -1,
				GID:   -1,
				Argv0: "custom-sh",
				Args:  []string{"bash"},
			},
		},
		{
			name:        "MissingArgv0Arg",
			args:        []string{"--argv0"},
			errContains: "--argv0 takes one argument",
		},
		{
			name:        "DuplicateArgv0",
			args:        []string{"--argv0", "foo", "--argv0", "bar", "bash"},
			errContains: "--argv0 used multiple times",
		},
		{
			name:        "EmptyArgv0",
			args:        []string{"--argv0", "", "bash"},
			errContains: "--argv0 does not support an empty value",
		},
		{
			name: "PermsTmpfs",
			args: []string{"--perms", "0700", "--tmpfs", "/foo", "bash"},
			wantCfg: &bwrapConfig{
				Env:    os.Environ(),
				UID:    -1,
				GID:    -1,
				Mounts: []sandbox.Mount{{Type: sandbox.MountTypeTmpfs, Destination: "/foo", Mode: permsPtr(0700)}},
				Args:   []string{"bash"},
			},
		},
		{
			// Without --perms the mount carries no mode, leaving gVisor's tmpfs
			// default of 01777 in place.
			name: "TmpfsDefaultPerms",
			args: []string{"--tmpfs", "/foo", "bash"},
			wantCfg: &bwrapConfig{
				Env:    os.Environ(),
				UID:    -1,
				GID:    -1,
				Mounts: []sandbox.Mount{{Type: sandbox.MountTypeTmpfs, Destination: "/foo"}},
				Args:   []string{"bash"},
			},
		},
		{
			name: "PermsDir",
			args: []string{"--perms", "0700", "--dir", "/foo", "bash"},
			wantCfg: &bwrapConfig{
				Env:    os.Environ(),
				UID:    -1,
				GID:    -1,
				Mounts: []sandbox.Mount{{Type: sandbox.MountTypeTmpfs, Destination: "/foo", Mode: permsPtr(0700)}},
				Args:   []string{"bash"},
			},
		},
		{
			// With no bind mount behind it, --dir becomes a tmpfs mount. Without
			// --perms it carries no mode, leaving gVisor's tmpfs default of 01777
			// in place.
			name: "DirDefaultPerms",
			args: []string{"--dir", "/foo", "bash"},
			wantCfg: &bwrapConfig{
				Env:    os.Environ(),
				UID:    -1,
				GID:    -1,
				Mounts: []sandbox.Mount{{Type: sandbox.MountTypeTmpfs, Destination: "/foo"}},
				Args:   []string{"bash"},
			},
		},
		{
			// A bind mount behind DEST makes --dir a host directory with
			// bubblewrap's default mode rather than a tmpfs mount.
			name: "DirUnderBind",
			args: []string{"--bind", mntSrc, "/mnt", "--dir", "/mnt/new", "bash"},
			wantCfg: &bwrapConfig{
				Env:      os.Environ(),
				UID:      -1,
				GID:      -1,
				Mounts:   []sandbox.Mount{{Type: sandbox.MountTypeBind, Source: mntSrc, Destination: "/mnt"}},
				HostDirs: []HostDir{{Dest: "/mnt/new", Path: mntSrc + "/new", Perms: 0755}},
				Args:     []string{"bash"},
			},
		},
		{
			name: "PermsDirUnderBind",
			args: []string{"--bind", mntSrc, "/mnt", "--perms", "0700", "--dir", "/mnt/new", "bash"},
			wantCfg: &bwrapConfig{
				Env:      os.Environ(),
				UID:      -1,
				GID:      -1,
				Mounts:   []sandbox.Mount{{Type: sandbox.MountTypeBind, Source: mntSrc, Destination: "/mnt"}},
				HostDirs: []HostDir{{Dest: "/mnt/new", Path: mntSrc + "/new", Perms: 0700}},
				Args:     []string{"bash"},
			},
		},
		{
			name: "DirUnderReadOnlyBind",
			args: []string{"--ro-bind", "/", "/", "--dir", "/usr", "bash"},
			wantCfg: &bwrapConfig{
				Env:      os.Environ(),
				UID:      -1,
				GID:      -1,
				Mounts:   []sandbox.Mount{rootBind},
				HostDirs: []HostDir{{Dest: "/usr", Path: "/usr", ReadOnly: true, Perms: 0755}},
				Args:     []string{"bash"},
			},
		},
		{
			// A tmpfs mounted over the bind hides it, so DEST lives in the
			// sandbox again and --dir falls back to a tmpfs mount.
			name: "DirUnderTmpfsOverBind",
			args: []string{"--bind", mntSrc, "/mnt", "--tmpfs", "/mnt", "--dir", "/mnt/new", "bash"},
			wantCfg: &bwrapConfig{
				Env: os.Environ(),
				UID: -1,
				GID: -1,
				Mounts: []sandbox.Mount{
					{Type: sandbox.MountTypeBind, Source: mntSrc, Destination: "/mnt"},
					{Type: sandbox.MountTypeTmpfs, Destination: "/mnt"},
					{Type: sandbox.MountTypeTmpfs, Destination: "/mnt/new"},
				},
				Args: []string{"bash"},
			},
		},
		{
			// An earlier tmpfs at DEST is the directory already, so --dir
			// leaves it, and its mode, alone.
			name: "DirOnTmpfs",
			args: []string{"--perms", "0700", "--tmpfs", "/mnt", "--dir", "/mnt/", "bash"},
			wantCfg: &bwrapConfig{
				Env:    os.Environ(),
				UID:    -1,
				GID:    -1,
				Mounts: []sandbox.Mount{{Type: sandbox.MountTypeTmpfs, Destination: "/mnt", Mode: permsPtr(0700)}},
				Args:   []string{"bash"},
			},
		},
		{
			name: "DirOnProc",
			args: []string{"--proc", "/proc", "--dir", "/proc", "bash"},
			wantCfg: &bwrapConfig{
				Env:    os.Environ(),
				UID:    -1,
				GID:    -1,
				Mounts: []sandbox.Mount{{Type: sandbox.MountTypeProc, Destination: "/proc"}},
				Args:   []string{"bash"},
			},
		},
		{
			// A mount point's parents exist once the mount is in place.
			name: "DirAboveMount",
			args: []string{"--tmpfs", "/mnt/a/b", "--dir", "/mnt/a", "--dir", "/mnt", "bash"},
			wantCfg: &bwrapConfig{
				Env:    os.Environ(),
				UID:    -1,
				GID:    -1,
				Mounts: []sandbox.Mount{{Type: sandbox.MountTypeTmpfs, Destination: "/mnt/a/b"}},
				Args:   []string{"bash"},
			},
		},
		{
			name: "RepeatedDir",
			args: []string{"--dir", "/foo", "--perms", "0700", "--dir", "/foo", "bash"},
			wantCfg: &bwrapConfig{
				Env:    os.Environ(),
				UID:    -1,
				GID:    -1,
				Mounts: []sandbox.Mount{{Type: sandbox.MountTypeTmpfs, Destination: "/foo"}},
				Args:   []string{"bash"},
			},
		},
		{
			// A path next to a mount, rather than above it, does not exist yet.
			name: "DirNextToMount",
			args: []string{"--tmpfs", "/mnt/a", "--dir", "/mnt/ab", "bash"},
			wantCfg: &bwrapConfig{
				Env: os.Environ(),
				UID: -1,
				GID: -1,
				Mounts: []sandbox.Mount{
					{Type: sandbox.MountTypeTmpfs, Destination: "/mnt/a"},
					{Type: sandbox.MountTypeTmpfs, Destination: "/mnt/ab"},
				},
				Args: []string{"bash"},
			},
		},
		{
			name: "DirRoot",
			args: []string{"--dir", "/", "bash"},
			wantCfg: &bwrapConfig{
				Env:  os.Environ(),
				UID:  -1,
				GID:  -1,
				Args: []string{"bash"},
			},
		},
		{
			name: "BindTry",
			args: []string{"--bind-try", mntSrc, "/mnt", "bash"},
			wantCfg: &bwrapConfig{
				Env:    os.Environ(),
				UID:    -1,
				GID:    -1,
				Mounts: []sandbox.Mount{{Type: sandbox.MountTypeBind, Source: mntSrc, Destination: "/mnt"}},
				Args:   []string{"bash"},
			},
		},
		{
			name: "RoBindTry",
			args: []string{"--ro-bind-try", mntSrc, "/mnt", "bash"},
			wantCfg: &bwrapConfig{
				Env:    os.Environ(),
				UID:    -1,
				GID:    -1,
				Mounts: []sandbox.Mount{{Type: sandbox.MountTypeBind, Source: mntSrc, Destination: "/mnt", ReadOnly: true}},
				Args:   []string{"bash"},
			},
		},
		{
			// A missing SRC drops the mount, and parsing carries on with the
			// next flag.
			name: "BindTryMissingSource",
			args: []string{"--bind-try", mntSrc + "/missing", "/mnt", "--ro-bind-try", mntSrc + "/missing", "/opt", "--tmpfs", "/tmp", "bash"},
			wantCfg: &bwrapConfig{
				Env:    os.Environ(),
				UID:    -1,
				GID:    -1,
				Mounts: []sandbox.Mount{{Type: sandbox.MountTypeTmpfs, Destination: "/tmp"}},
				Args:   []string{"bash"},
			},
		},
		{
			// A dangling symlink is a missing SRC.
			name: "BindTryDanglingSymlink",
			args: []string{"--bind-try", mntSrcDangling, "/mnt", "--ro-bind-try", mntSrcDangling, "/opt", "bash"},
			wantCfg: &bwrapConfig{
				Env:  os.Environ(),
				UID:  -1,
				GID:  -1,
				Args: []string{"bash"},
			},
		},
		{
			// SRC is checked first, so DEST does not matter when SRC is
			// missing.
			name: "BindTryMissingSourceEmptyDest",
			args: []string{"--bind-try", mntSrc + "/missing", "", "bash"},
			wantCfg: &bwrapConfig{
				Env:  os.Environ(),
				UID:  -1,
				GID:  -1,
				Args: []string{"bash"},
			},
		},
		{
			// --bind and --ro-bind need SRC to exist when the command line is
			// parsed.
			name:        "BindSourceFromDir",
			args:        []string{"--bind", mntSrc, "/mnt", "--dir", "/mnt/new", "--ro-bind", mntSrc + "/new", "/opt", "bash"},
			errContains: "Can't find source path",
		},
		{
			// SRC is checked as given, so a ".." after a missing component
			// does not reach the existing mntSrc.
			name:        "BindMissingDotDot",
			args:        []string{"--bind", mntSrc + "/missing/..", "/mnt", "bash"},
			errContains: "Can't find source path",
		},
		{
			name: "BindTryMissingDotDot",
			args: []string{"--bind-try", mntSrc + "/missing/..", "/mnt", "bash"},
			wantCfg: &bwrapConfig{
				Env:  os.Environ(),
				UID:  -1,
				GID:  -1,
				Args: []string{"bash"},
			},
		},
		{
			name:        "BindFileWithSlash",
			args:        []string{"--ro-bind", mntSrcFile + "/", "/mnt", "bash"},
			errContains: "not a directory",
		},
		{
			name:        "BindEmptyDest",
			args:        []string{"--bind", mntSrc, "", "bash"},
			errContains: "destination path is empty",
		},
		{
			name:        "BindTryEmptyDest",
			args:        []string{"--bind-try", mntSrc, "", "bash"},
			errContains: "destination path is empty",
		},
		{
			// Only a missing SRC is skipped. A path through a regular file
			// fails with ENOTDIR.
			name:        "BindTryNotDir",
			args:        []string{"--ro-bind-try", mntSrcFile + "/child", "/mnt", "bash"},
			errContains: "not a directory",
		},
		{
			name:        "BindMissingSource",
			args:        []string{"--bind", mntSrc + "/missing", "/mnt", "bash"},
			errContains: "Can't find source path",
		},
		{
			name:        "BindDanglingSymlink",
			args:        []string{"--ro-bind", mntSrcDangling, "/mnt", "bash"},
			errContains: "Can't find source path",
		},
		{
			name:        "BindEmptySource",
			args:        []string{"--bind", "", "/mnt", "bash"},
			errContains: "source path is empty",
		},
		{
			name:        "BindTryEmptySource",
			args:        []string{"--ro-bind-try", "", "/mnt", "bash"},
			errContains: "source path is empty",
		},
		{
			name:        "MissingBindTryArgs",
			args:        []string{"--bind-try", mntSrc},
			errContains: "--bind-try takes 2 arguments",
		},
		{
			name:        "MissingRoBindTryArgs",
			args:        []string{"--ro-bind-try", mntSrc},
			errContains: "--ro-bind-try takes 2 arguments",
		},
		{
			name: "Version",
			args: []string{"--version"},
			wantCfg: &bwrapConfig{
				Env:          os.Environ(),
				UID:          -1,
				GID:          -1,
				PrintVersion: true,
			},
		},
		{
			// parseBwrapArgs stops at --version, so it checks neither the
			// later arguments nor the pending --perms. runsc's own flag parser
			// still rejects unknown options there.
			name: "VersionStopsParsing",
			args: []string{"--chdir", "/tmp", "--perms", "0700", "--version", "--unknown", "--bind"},
			wantCfg: &bwrapConfig{
				Env:          os.Environ(),
				UID:          -1,
				GID:          -1,
				Chdir:        "/tmp",
				PrintVersion: true,
			},
		},
		{
			// --version as the value of a flag is not the --version flag.
			name: "VersionAsFlagValue",
			args: []string{"--chdir", "--version", "bash"},
			wantCfg: &bwrapConfig{
				Env:   os.Environ(),
				UID:   -1,
				GID:   -1,
				Chdir: "--version",
				Args:  []string{"bash"},
			},
		},
		{
			name: "VersionInCommand",
			args: []string{"bash", "--version"},
			wantCfg: &bwrapConfig{
				Env:  os.Environ(),
				UID:  -1,
				GID:  -1,
				Args: []string{"bash", "--version"},
			},
		},
		{
			name: "VersionAfterDelimiter",
			args: []string{"--", "--version"},
			wantCfg: &bwrapConfig{
				Env:  os.Environ(),
				UID:  -1,
				GID:  -1,
				Args: []string{"--version"},
			},
		},
		{
			name:        "SingleDashVersion",
			args:        []string{"-version"},
			errContains: "Unknown option: -version",
		},
		{
			name:        "VersionWithValue",
			args:        []string{"--version=true"},
			errContains: "Unknown option: --version=true",
		},
		{
			name:        "VersionAfterUnknownFlag",
			args:        []string{"--unknown", "--version"},
			errContains: "Unknown option: --unknown",
		},
		{
			name:        "MissingDirArg",
			args:        []string{"--dir"},
			errContains: "--dir takes 1 argument",
		},
		{
			name:        "MissingPermsArg",
			args:        []string{"--perms"},
			errContains: "--perms takes 1 argument",
		},
		{
			name:        "NonOctalPerms",
			args:        []string{"--perms", "0799", "--tmpfs", "/foo", "bash"},
			errContains: "--perms takes an octal argument",
		},
		{
			name:        "PermsTooLarge",
			args:        []string{"--perms", "10000", "--tmpfs", "/foo", "bash"},
			errContains: "--perms takes an octal argument",
		},
		{
			name:        "DuplicatePerms",
			args:        []string{"--perms", "0700", "--perms", "0700", "--tmpfs", "/foo", "bash"},
			errContains: "--perms given twice",
		},
		{
			name:        "PermsWithoutOperation",
			args:        []string{"--perms", "0700", "--ro-bind", "/", "/", "--", "bash"},
			errContains: "--perms must be followed by",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parseBwrapArgs(tc.args)
			wantError := tc.errContains != ""
			if wantError {
				if err == nil {
					t.Fatalf("got nil, want error containing %v", tc.errContains)
				}
				if !strings.Contains(err.Error(), tc.errContains) {
					t.Fatalf("got error %v, want error containing %v", err, tc.errContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}

			if diff := cmp.Diff(cfg, tc.wantCfg, cmpopts.IgnoreUnexported(bwrapConfig{})); diff != "" {
				t.Errorf("bwrapConfig mismatch (-got +want):\n%s", diff)
			}
		})
	}
}

// TestBindSource checks the bind mount sources after setupHost. The kernel
// looks up SRC, so a ".." goes to the parent of the directory that the
// symlinks before it point to, and the mount source is the host path that it
// finds. setupHost applies each --dir before it looks up the -try sources
// after it. In args, wantMounts and wantHostDirs, ROOT is a new host
// directory for each case.
func TestBindSource(t *testing.T) {
	// newRoot creates the host directory tree for one case.
	newRoot := func(t *testing.T) string {
		root, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		for _, dir := range []string{"releases/v1", "releases/v2", "real/sub", "other", "data"} {
			if err := os.MkdirAll(filepath.Join(root, dir), 0755); err != nil {
				t.Fatal(err)
			}
		}
		for _, file := range []string{"releases/v1/data", "file"} {
			if err := os.WriteFile(filepath.Join(root, file), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		for link, target := range map[string]string{
			"current":    "releases/v1",
			"c2":         "current",
			"c3":         "c2",
			"datalink":   "releases/v1/data",
			"alias":      "real",
			"rootlink":   "/",
			"dangling":   "missing",
			"real/up":    "../other",
			"real/dead":  "gone",
			"real/later": "made",
			"real/odd":   "nothere/../sub",
		} {
			if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}
	realBind := sandbox.Mount{Type: sandbox.MountTypeBind, Source: "ROOT/real", Destination: "/mnt"}

	tests := []struct {
		name string
		// dir is the working directory, relative to ROOT, if set.
		dir string
		// setup, if set, changes the host before the parse.
		setup func(t *testing.T, root string)
		// unprivileged reports whether the case needs a caller that is not
		// root.
		unprivileged bool
		args         []string
		wantMounts   []sandbox.Mount
		wantHostDirs []HostDir
		// wantEnv, if set, is the environment after the parse.
		wantEnv     []string
		errContains string
	}{
		{
			name:       "TryDotDotAfterSymlink",
			args:       []string{"--ro-bind-try", "ROOT/current/..", "/opt", "bash"},
			wantMounts: []sandbox.Mount{{Type: sandbox.MountTypeBind, Source: "ROOT/releases", Destination: "/opt", ReadOnly: true}},
		},
		{
			name:       "BindDotDotAfterSymlink",
			args:       []string{"--bind", "ROOT/current/../v2", "/opt", "bash"},
			wantMounts: []sandbox.Mount{{Type: sandbox.MountTypeBind, Source: "ROOT/releases/v2", Destination: "/opt"}},
		},
		{
			name:       "DotDotAfterSymlinkChain",
			args:       []string{"--ro-bind-try", "ROOT/c3/..", "/opt", "bash"},
			wantMounts: []sandbox.Mount{{Type: sandbox.MountTypeBind, Source: "ROOT/releases", Destination: "/opt", ReadOnly: true}},
		},
		{
			name:       "SymlinkToFile",
			args:       []string{"--ro-bind-try", "ROOT/datalink", "/opt/data", "bash"},
			wantMounts: []sandbox.Mount{{Type: sandbox.MountTypeBind, Source: "ROOT/releases/v1/data", Destination: "/opt/data", ReadOnly: true}},
		},
		{
			name:        "DotDotAfterSymlinkToFile",
			args:        []string{"--ro-bind-try", "ROOT/datalink/..", "/opt", "bash"},
			errContains: "not a directory",
		},
		{
			// The working directory is a symlinked path in $PWD.
			name:       "RelativeDotDot",
			dir:        "current",
			args:       []string{"--ro-bind-try", "..", "/opt", "--ro-bind", "../v2", "/srv", "bash"},
			wantMounts: []sandbox.Mount{{Type: sandbox.MountTypeBind, Source: "ROOT/releases", Destination: "/opt", ReadOnly: true}, {Type: sandbox.MountTypeBind, Source: "ROOT/releases/v2", Destination: "/srv", ReadOnly: true}},
		},
		{
			// Only SRC "/" mounts the submounts of the host root.
			name:       "HostRoot",
			args:       []string{"--ro-bind-try", "/", "/opt", "bash"},
			wantMounts: []sandbox.Mount{{Type: sandbox.MountTypeBind, Source: "/", Destination: "/opt", ReadOnly: true, Recursive: true, Private: true, NoSuid: true, NoDev: true}},
		},
		{
			// A symlink to "/" mounts the root directory without its
			// submounts.
			name: "SymlinkToRoot",
			args: []string{"--ro-bind", "ROOT/rootlink", "/opt", "--bind-try", "ROOT/rootlink", "/srv", "bash"},
			wantMounts: []sandbox.Mount{
				{Type: sandbox.MountTypeBind, Source: "/", Destination: "/opt", ReadOnly: true},
				{Type: sandbox.MountTypeBind, Source: "/", Destination: "/srv"},
			},
		},
		{
			// $PWD spells the host root through a symlink, so a relative
			// SRC for the working directory mounts it without submounts.
			name: "RelativeSymlinkToRoot",
			dir:  "rootlink",
			args: []string{"--ro-bind", ".", "/opt", "--bind-try", "./", "/srv", "bash"},
			wantMounts: []sandbox.Mount{
				{Type: sandbox.MountTypeBind, Source: "/", Destination: "/opt", ReadOnly: true},
				{Type: sandbox.MountTypeBind, Source: "/", Destination: "/srv"},
			},
		},
		{
			// SRC is spelled through a symlink to the directory that --dir
			// creates.
			name:         "TrySourceFromDirThroughSymlink",
			args:         []string{"--bind", "ROOT/real", "/mnt", "--dir", "/mnt/new", "--ro-bind-try", "ROOT/alias/new", "/mnt/new", "bash"},
			wantMounts:   []sandbox.Mount{realBind, {Type: sandbox.MountTypeBind, Source: "ROOT/real/new", Destination: "/mnt/new", ReadOnly: true}},
			wantHostDirs: []HostDir{{Dest: "/mnt/new", Path: "ROOT/real/new", Perms: 0755}},
		},
		{
			// The bind mount behind --dir is spelled through a symlink.
			name:         "TrySourceFromDirUnderSymlinkBind",
			args:         []string{"--bind", "ROOT/alias", "/mnt", "--dir", "/mnt/new", "--ro-bind-try", "ROOT/real/new", "/mnt/new", "bash"},
			wantMounts:   []sandbox.Mount{realBind, {Type: sandbox.MountTypeBind, Source: "ROOT/real/new", Destination: "/mnt/new", ReadOnly: true}},
			wantHostDirs: []HostDir{{Dest: "/mnt/new", Path: "ROOT/real/new", Perms: 0755}},
		},
		{
			name:         "TrySourceFromDirRelative",
			dir:          "alias",
			args:         []string{"--bind", ".", "/mnt", "--dir", "/mnt/new", "--ro-bind-try", "new", "/opt", "bash"},
			wantMounts:   []sandbox.Mount{realBind, {Type: sandbox.MountTypeBind, Source: "ROOT/real/new", Destination: "/opt", ReadOnly: true}},
			wantHostDirs: []HostDir{{Dest: "/mnt/new", Path: "ROOT/real/new", Perms: 0755}},
		},
		{
			name:         "TrySourceFromDirDotDot",
			args:         []string{"--bind", "ROOT/real", "/mnt", "--dir", "/mnt/a/b", "--ro-bind-try", "ROOT/alias/a/b/..", "/mnt/a", "bash"},
			wantMounts:   []sandbox.Mount{realBind, {Type: sandbox.MountTypeBind, Source: "ROOT/real/a", Destination: "/mnt/a", ReadOnly: true}},
			wantHostDirs: []HostDir{{Dest: "/mnt/a/b", Path: "ROOT/real/a/b", Perms: 0755}},
		},
		{
			// A ".." after a directory that no --dir creates goes through a
			// missing directory, so the mount is skipped.
			name:         "TrySourceFromDirMissingDotDot",
			args:         []string{"--bind", "ROOT/real", "/mnt", "--dir", "/mnt/new", "--ro-bind-try", "ROOT/alias/new/sub/..", "/mnt/new", "--ro-bind-try", "ROOT/alias/x/../new", "/opt", "bash"},
			wantMounts:   []sandbox.Mount{realBind},
			wantHostDirs: []HostDir{{Dest: "/mnt/new", Path: "ROOT/real/new", Perms: 0755}},
		},
		{
			// SRC is a dangling symlink to the directory that --dir
			// creates.
			name:         "TrySourceFromDirDanglingSymlink",
			args:         []string{"--bind", "ROOT/real", "/mnt", "--dir", "/mnt/made", "--ro-bind-try", "ROOT/real/later", "/mnt/made", "bash"},
			wantMounts:   []sandbox.Mount{realBind, {Type: sandbox.MountTypeBind, Source: "ROOT/real/made", Destination: "/mnt/made", ReadOnly: true}},
			wantHostDirs: []HostDir{{Dest: "/mnt/made", Path: "ROOT/real/made", Perms: 0755}},
		},
		{
			// The second --dir goes through a symlink to the directory that
			// the first --dir creates.
			name:       "TrySourceFromDirThroughEarlierDir",
			args:       []string{"--bind", "ROOT/real", "/mnt", "--dir", "/mnt/made", "--dir", "/mnt/later/new", "--ro-bind-try", "ROOT/real/made/new", "/opt", "bash"},
			wantMounts: []sandbox.Mount{realBind, {Type: sandbox.MountTypeBind, Source: "ROOT/real/made/new", Destination: "/opt", ReadOnly: true}},
			wantHostDirs: []HostDir{
				{Dest: "/mnt/made", Path: "ROOT/real/made", Perms: 0755},
				{Dest: "/mnt/later/new", Path: "ROOT/real/later/new", Perms: 0755},
			},
		},
		{
			// --dir does not create the directory at a dangling symlink.
			name:         "TrySourceFromDirAtDanglingSymlink",
			args:         []string{"--bind", "ROOT/real", "/mnt", "--dir", "/mnt/later", "--ro-bind-try", "ROOT/real/later", "/opt", "--ro-bind-try", "ROOT/real/made", "/srv", "bash"},
			wantMounts:   []sandbox.Mount{realBind},
			wantHostDirs: []HostDir{{Dest: "/mnt/later", Path: "ROOT/real/later", Perms: 0755}},
		},
		{
			// SRC with a trailing "/" or "/." also goes through the dangling
			// symlink at the --dir path, so the mounts are skipped.
			name:         "TrySourceFromDirAtDanglingSymlinkSlash",
			args:         []string{"--bind", "ROOT", "/mnt", "--dir", "/mnt/dangling", "--ro-bind-try", "ROOT/dangling/", "/opt", "--bind-try", "ROOT/dangling/.", "/srv", "bash"},
			wantMounts:   []sandbox.Mount{{Type: sandbox.MountTypeBind, Source: "ROOT", Destination: "/mnt"}},
			wantHostDirs: []HostDir{{Dest: "/mnt/dangling", Path: "ROOT/dangling", Perms: 0755}},
		},
		{
			// The symlink target goes through real/nothere, which no --dir
			// creates.
			name:       "TrySourceSymlinkThroughMissingDir",
			args:       []string{"--ro-bind-try", "ROOT/real/odd", "/opt", "bash"},
			wantMounts: nil,
		},
		{
			name:         "TrySourceSymlinkThroughCreatedDir",
			args:         []string{"--bind", "ROOT/real", "/mnt", "--dir", "/mnt/nothere", "--ro-bind-try", "ROOT/real/odd", "/opt", "bash"},
			wantMounts:   []sandbox.Mount{realBind, {Type: sandbox.MountTypeBind, Source: "ROOT/real/sub", Destination: "/opt", ReadOnly: true}},
			wantHostDirs: []HostDir{{Dest: "/mnt/nothere", Path: "ROOT/real/nothere", Perms: 0755}},
		},
		{
			// --dir creates a parent of SRC, not SRC.
			name:         "TrySourceBelowDir",
			args:         []string{"--bind", "ROOT/real", "/mnt", "--dir", "/mnt/new", "--ro-bind-try", "ROOT/real/new/sub", "/opt", "bash"},
			wantMounts:   []sandbox.Mount{realBind},
			wantHostDirs: []HostDir{{Dest: "/mnt/new", Path: "ROOT/real/new", Perms: 0755}},
		},
		{
			// --dir creates SRC as a parent of its own directory.
			name:         "TrySourceAboveDir",
			args:         []string{"--bind", "ROOT/real", "/mnt", "--dir", "/mnt/new/sub", "--ro-bind-try", "ROOT/real/new", "/opt", "bash"},
			wantMounts:   []sandbox.Mount{realBind, {Type: sandbox.MountTypeBind, Source: "ROOT/real/new", Destination: "/opt", ReadOnly: true}},
			wantHostDirs: []HostDir{{Dest: "/mnt/new/sub", Path: "ROOT/real/new/sub", Perms: 0755}},
		},
		{
			// A --dir below a sibling with the same prefix does not create
			// SRC.
			name:         "TrySourceFromSiblingDir",
			args:         []string{"--bind", "ROOT/real", "/mnt", "--dir", "/mnt/newdir", "--ro-bind-try", "ROOT/real/new", "/opt", "bash"},
			wantMounts:   []sandbox.Mount{realBind},
			wantHostDirs: []HostDir{{Dest: "/mnt/newdir", Path: "ROOT/real/newdir", Perms: 0755}},
		},
		{
			// A --dir declared after the -try flag does not count.
			name:         "TrySourceFromLaterDir",
			args:         []string{"--ro-bind-try", "ROOT/real/new", "/opt", "--bind", "ROOT/real", "/mnt", "--dir", "/mnt/new", "bash"},
			wantMounts:   []sandbox.Mount{realBind},
			wantHostDirs: []HostDir{{Dest: "/mnt/new", Path: "ROOT/real/new", Perms: 0755}},
		},
		{
			// A --dir that exists under a read-only bind creates nothing.
			name:         "TrySourceFromReadOnlyDir",
			args:         []string{"--ro-bind", "ROOT/real", "/mnt", "--dir", "/mnt/sub", "--bind-try", "ROOT/real/sub/new", "/opt", "bash"},
			wantMounts:   []sandbox.Mount{{Type: sandbox.MountTypeBind, Source: "ROOT/real", Destination: "/mnt", ReadOnly: true}},
			wantHostDirs: []HostDir{{Dest: "/mnt/sub", Path: "ROOT/real/sub", ReadOnly: true, Perms: 0755}},
		},
		{
			// A --dir after a -try mount whose SRC an earlier --dir creates is
			// on the host below that SRC.
			name:       "DirBelowTrySourceFromDir",
			args:       []string{"--bind", "ROOT/real", "/mnt", "--dir", "/mnt/new", "--bind-try", "ROOT/real/new", "/opt", "--dir", "/opt/sub", "bash"},
			wantMounts: []sandbox.Mount{realBind, {Type: sandbox.MountTypeBind, Source: "ROOT/real/new", Destination: "/opt"}},
			wantHostDirs: []HostDir{
				{Dest: "/mnt/new", Path: "ROOT/real/new", Perms: 0755},
				{Dest: "/opt/sub", Path: "ROOT/real/new/sub", Perms: 0755},
			},
		},
		{
			// --clearenv sets PWD from the mounts, which include the -try
			// mount whose SRC goes through the directory that --dir creates.
			name:         "ClearEnvAfterTrySourceFromDir",
			dir:          "real/sub",
			args:         []string{"--bind", "ROOT/other", "/x", "--dir", "/x/new", "--bind-try", "ROOT/other/new/../../real/sub", "/opt", "--clearenv", "bash"},
			wantMounts:   []sandbox.Mount{{Type: sandbox.MountTypeBind, Source: "ROOT/other", Destination: "/x"}, {Type: sandbox.MountTypeBind, Source: "ROOT/real/sub", Destination: "/opt"}},
			wantHostDirs: []HostDir{{Dest: "/x/new", Path: "ROOT/other/new", Perms: 0755}},
			wantEnv:      []string{"PWD=/opt"},
		},
		{
			// The kernel follows /proc/self/root to the root of the process,
			// not to the path that readlink returns.
			name:        "BindProcObjectLink",
			args:        []string{"--ro-bind", "/proc/self/root/ROOT", "/opt", "bash"},
			errContains: "procfs link",
		},
		{
			name:        "TryProcObjectLink",
			args:        []string{"--ro-bind-try", "/proc/self/root/ROOT/missing", "/opt", "bash"},
			errContains: "procfs link",
		},
		{
			// /proc/self is a plain symlink in the root of procfs.
			name:       "BindProcSelf",
			args:       []string{"--ro-bind", "/proc/self/..", "/opt", "bash"},
			wantMounts: []sandbox.Mount{{Type: sandbox.MountTypeBind, Source: "/proc", Destination: "/opt", ReadOnly: true}},
		},
		{
			// The --dir below the dangling symlink fails, so setupHost
			// fails.
			name:        "TrySourceFromDirBelowDanglingSymlink",
			args:        []string{"--bind", "ROOT/real", "/mnt", "--dir", "/mnt/dead/new", "--ro-bind-try", "ROOT/alias/dead/new", "/opt", "bash"},
			errContains: "Can't mkdir /mnt/dead/new",
		},
		{
			// The path that the kernel gives for a deleted directory does
			// not name it.
			name: "DeletedWorkingDir",
			dir:  "data",
			setup: func(t *testing.T, root string) {
				if err := os.Remove(filepath.Join(root, "data")); err != nil {
					t.Fatal(err)
				}
			},
			args:        []string{"--bind", ".", "/mnt", "bash"},
			errContains: "does not name the source",
		},
		{
			// The kernel checks the search permission on each directory.
			name: "SearchPermission",
			setup: func(t *testing.T, root string) {
				locked := filepath.Join(root, "locked")
				if err := os.Mkdir(locked, 0); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := os.Chmod(locked, 0755); err != nil {
						t.Error(err)
					}
				})
			},
			unprivileged: true,
			args:         []string{"--ro-bind-try", "ROOT/locked/../data", "/opt", "bash"},
			errContains:  "permission denied",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.unprivileged && os.Geteuid() == 0 {
				t.Skip("root bypasses directory permissions")
			}
			root := newRoot(t)
			expand := func(s string) string { return strings.ReplaceAll(s, "ROOT", root) }
			if tc.dir != "" {
				t.Chdir(filepath.Join(root, tc.dir))
			}
			if tc.setup != nil {
				tc.setup(t, root)
			}
			var args []string
			for _, arg := range tc.args {
				args = append(args, expand(arg))
			}
			cfg, err := parseBwrapArgs(args)
			if err == nil {
				err = cfg.setupHost(-1, -1)
			}
			if tc.errContains != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errContains) {
					t.Fatalf("got error %v, want error containing %q", err, tc.errContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}
			var wantMounts []sandbox.Mount
			for _, m := range tc.wantMounts {
				m.Source = expand(m.Source)
				wantMounts = append(wantMounts, m)
			}
			var wantHostDirs []HostDir
			for _, d := range tc.wantHostDirs {
				d.Path = expand(d.Path)
				wantHostDirs = append(wantHostDirs, d)
			}
			if diff := cmp.Diff(wantMounts, cfg.Mounts, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Mounts mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(wantHostDirs, cfg.HostDirs, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("HostDirs mismatch (-want +got):\n%s", diff)
			}
			if tc.wantEnv != nil {
				if diff := cmp.Diff(tc.wantEnv, cfg.Env); diff != "" {
					t.Errorf("Env mismatch (-want +got):\n%s", diff)
				}
			}
		})
	}

	// current points to releases/v1, one level deeper than current itself, so
	// enough ".." segments clean lexically to "/" while the kernel stops at
	// the top-level directory of root. That mount must not get host-root
	// submount options.
	t.Run("DotDotCleanedToRootNotHostRoot", func(t *testing.T) {
		root := newRoot(t)
		dir := filepath.Join(root, "current")
		t.Chdir(dir)
		depth := strings.Count(dir, "/")
		relSrc := strings.TrimSuffix(strings.Repeat("../", depth), "/")
		topDir := "/" + strings.Split(root, "/")[1]
		wantMounts := []sandbox.Mount{{Type: sandbox.MountTypeBind, Source: topDir, Destination: "/opt", ReadOnly: true}}
		for _, src := range []string{relSrc, dir + "/" + relSrc} {
			cfg, err := parseBwrapArgs([]string{"--ro-bind", src, "/opt", "bash"})
			if err != nil {
				t.Fatalf("parseBwrapArgs(%q) failed: %v", src, err)
			}
			if diff := cmp.Diff(wantMounts, cfg.Mounts, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("src %q Mounts mismatch (-want +got):\n%s", src, diff)
			}
		}
	})
}

// TestHostPath checks which mount, if any, backs a sandbox path.
func TestHostPath(t *testing.T) {
	cfg := &bwrapConfig{Mounts: []sandbox.Mount{
		{Type: sandbox.MountTypeBind, Source: "/", Destination: "/", ReadOnly: true},
		{Type: sandbox.MountTypeBind, Source: "/host/data", Destination: "/data"},
		{Type: sandbox.MountTypeTmpfs, Destination: "/data/tmp"},
		{Type: sandbox.MountTypeBind, Source: "/host/cache", Destination: "/data/tmp/cache", ReadOnly: true},
		{Type: sandbox.MountTypeBind, Source: "/host/old", Destination: "/old"},
		{Type: sandbox.MountTypeTmpfs, Destination: "/old"},
	}}
	tests := []struct {
		path     string
		wantHost string
		wantRO   bool
		wantOK   bool
	}{
		// The root bind backs everything no other mount covers.
		{path: "/usr/lib", wantHost: "/usr/lib", wantRO: true, wantOK: true},
		{path: "/", wantHost: "/", wantRO: true, wantOK: true},
		// A bind maps its destination and anything below it.
		{path: "/data", wantHost: "/host/data", wantOK: true},
		{path: "/data/a/b", wantHost: "/host/data/a/b", wantOK: true},
		{path: "/data//a/../b/", wantHost: "/host/data/b", wantOK: true},
		// A tmpfs under the bind takes its subtree out of the host.
		{path: "/data/tmp"},
		{path: "/data/tmp/x"},
		// A bind under that tmpfs puts its subtree back on the host.
		{path: "/data/tmp/cache/x", wantHost: "/host/cache/x", wantRO: true, wantOK: true},
		// A tmpfs mounted over a bind hides the bind.
		{path: "/old/x"},
		// Prefix matches are on path components, not characters.
		{path: "/database", wantHost: "/database", wantRO: true, wantOK: true},
		// A relative path matches no mount.
		{path: "data/x"},
	}
	for _, tc := range tests {
		bind, host, ok := cfg.hostPath(tc.path)
		if ok != tc.wantOK || host != tc.wantHost || bind.ReadOnly != tc.wantRO {
			t.Errorf("hostPath(%q) = %q, readOnly=%v, %v; want %q, readOnly=%v, %v",
				tc.path, host, bind.ReadOnly, ok, tc.wantHost, tc.wantRO, tc.wantOK)
		}
	}
}

// TestMapCWD checks that the host working directory maps to the sandbox path
// of the bind that contains it, when a symlink is in the path of the bind
// source, of the working directory, or of both. An explicit --chdir path
// that a SRC as given contains maps without a host lookup, so the sandbox
// looks up the rest of the path. In args, dir and want, ROOT is a new host
// directory for each case.
func TestMapCWD(t *testing.T) {
	tests := []struct {
		name string
		// dir is the working directory, if set.
		dir string
		// pwd, if set, is $PWD. Otherwise $PWD is dir, if set.
		pwd  string
		args []string
		want string
		// wantEnv, if set, is the environment after the parse.
		wantEnv []string
	}{
		{
			// $PWD names the working directory through a symlink, so its
			// spelling matches the writable bind before the physical path
			// matches the broader read-only bind.
			name: "ImplicitCWDPrefersPWDSpelling",
			dir:  "ROOT/deep",
			args: []string{"--bind", "ROOT/deep", "/work", "--ro-bind", "ROOT/real", "/sources"},
			want: "/work",
		},
		{
			name: "RelativeChdirPrefersPWDSpelling",
			dir:  "ROOT/deep",
			args: []string{"--bind", "ROOT/deep", "/work", "--ro-bind", "ROOT/real", "/sources", "--chdir", "hostrel"},
			want: "/work/hostrel",
		},
		{
			name: "RelativeDotBindPrefersPWDSpelling",
			dir:  "ROOT/deep",
			args: []string{"--ro-bind", "ROOT/real", "/sources", "--bind", ".", "/work"},
			want: "/work",
		},
		{
			name:    "ClearEnvImplicitCWDPrefersPWDSpelling",
			dir:     "ROOT/deep",
			args:    []string{"--bind", "ROOT/deep", "/work", "--ro-bind", "ROOT/real", "/sources", "--clearenv"},
			want:    "/work",
			wantEnv: []string{"PWD=/work"},
		},
		{
			// $PWD does not name the working directory, so it is not used.
			name: "ImplicitCWDIgnoresWrongPWD",
			dir:  "ROOT/real/child",
			pwd:  "ROOT/other",
			args: []string{"--ro-bind", "ROOT/other", "/other", "--bind", "ROOT/real", "/work"},
			want: "/work/child",
		},
		{
			// $PWD names the working directory only through the kernel
			// lookup of "..", which lexical matching cannot follow.
			name: "ImplicitCWDIgnoresUncleanPWD",
			dir:  "ROOT/real/child",
			pwd:  "ROOT/real/deep/..",
			args: []string{"--ro-bind", "ROOT/real", "/sources", "--bind", "ROOT/real/child", "/work"},
			want: "/sources/child",
		},
		{
			name: "ChdirThroughSymlinkBind",
			args: []string{"--ro-bind", "ROOT/current", "/work", "--chdir", "ROOT/current/child"},
			want: "/work/child",
		},
		{
			name: "ChdirThroughSymlink",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--chdir", "ROOT/current/child"},
			want: "/work/child",
		},
		{
			name: "ChdirResolved",
			args: []string{"--ro-bind", "ROOT/current", "/work", "--chdir", "ROOT/real/child"},
			want: "/work/child",
		},
		{
			name: "RelativeChdirThroughSymlink",
			dir:  "ROOT",
			args: []string{"--ro-bind", "ROOT/current", "/work", "--chdir", "current/child"},
			want: "/work/child",
		},
		{
			name: "ImplicitCWDThroughSymlink",
			dir:  "ROOT/current/child",
			args: []string{"--ro-bind", "ROOT/current", "/work"},
			want: "/work/child",
		},
		{
			// The host has no missing directory, and the resolved bind source
			// contains the path as given.
			name: "ChdirMissing",
			args: []string{"--ro-bind", "ROOT/current", "/work", "--chdir", "ROOT/real/missing"},
			want: "/work/missing",
		},
		{
			// The lookup fails at the procfs link, and no bind source
			// contains the path as given.
			name: "ChdirProcfsLink",
			dir:  "ROOT/real/child",
			args: []string{"--ro-bind", "ROOT/current", "/work", "--chdir", "/proc/self/cwd"},
			want: "/",
		},
		{
			name: "ChdirOutsideBinds",
			args: []string{"--ro-bind", "ROOT/current", "/work", "--chdir", "ROOT/other"},
			want: "/",
		},
		{
			// SRC as given contains the path as given, so the sandbox
			// follows the symlink.
			name: "ChdirThroughSymlinkOutsideBinds",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--chdir", "ROOT/real/abs"},
			want: "/work/abs",
		},
		{
			// The symlink cur is below a second bind in the sandbox, so
			// the sandbox must follow it, not the host.
			name: "ChdirThroughSymlinkBelowNestedBind",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--ro-bind", "ROOT/other", "/work/child", "--chdir", "ROOT/real/child/cur"},
			want: "/work/child/cur",
		},
		{
			// The bind source uses a symlink and --chdir uses the same
			// symlink, with cur below a second bind.
			name: "ChdirThroughSymlinkBindBelowNestedBind",
			args: []string{"--ro-bind", "ROOT/current", "/work", "--ro-bind", "ROOT/other", "/work/child", "--chdir", "ROOT/current/child/cur"},
			want: "/work/child/cur",
		},
		{
			// The bind source uses a symlink and --chdir uses the resolved
			// host path, with cur below a second bind.
			name: "ChdirResolvedThroughSymlinkBelowNestedBind",
			args: []string{"--ro-bind", "ROOT/current", "/work", "--ro-bind", "ROOT/other", "/work/child", "--chdir", "ROOT/real/child/cur"},
			want: "/work/child/cur",
		},
		{
			// The host has no build directory, so the lookup fails, but
			// SRC as given contains the path as given.
			name: "ChdirToTmpfsThroughSymlinkBind",
			args: []string{"--ro-bind", "ROOT/current", "/work", "--tmpfs", "/work/build", "--chdir", "ROOT/current/build"},
			want: "/work/build",
		},
		{
			// deep points to real/child, so deep/.. resolves to real while
			// cleaning it lexically gives ROOT. That cleaned path must not
			// capture a sibling bind.
			name: "BindDotDotAfterSymlinkChdirSibling",
			args: []string{"--ro-bind", "ROOT/deep/..", "/work", "--ro-bind", "ROOT/other", "/other", "--chdir", "ROOT/other"},
			want: "/other",
		},
		{
			name: "BindDotDotAfterSymlinkChdirOutside",
			args: []string{"--ro-bind", "ROOT/deep/..", "/work", "--chdir", "ROOT/other"},
			want: "/",
		},
		{
			name: "BindDotDotAfterSymlinkChdirResolved",
			args: []string{"--ro-bind", "ROOT/deep/..", "/work", "--chdir", "ROOT/real/child"},
			want: "/work/child",
		},
		{
			name: "BindDotDotAfterSymlinkChdirThroughDotDot",
			args: []string{"--ro-bind", "ROOT/deep/..", "/work", "--chdir", "ROOT/deep/../child"},
			want: "/work/child",
		},
		{
			name: "BindDotDotAfterSymlinkChdirThroughDotDotBeforeRoot",
			args: []string{"--ro-bind", "ROOT/deep/..", "/work", "--ro-bind", "/", "/", "--chdir", "ROOT/deep/../child"},
			want: "ROOT/real/child",
		},
		{
			// --chdir has ".." after a symlink, so the kernel resolves it
			// instead of cleaning ".." lexically.
			name: "ChdirDotDotAfterSymlinkUnderRoot",
			args: []string{"--ro-bind", "/", "/", "--chdir", "ROOT/deep/.."},
			want: "ROOT/real",
		},
		{
			name: "ChdirDotDotAfterSymlinkInsideBind",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--chdir", "ROOT/real/deep/.."},
			want: "/work/child",
		},
		{
			// ".." after a missing directory fails lookup instead of
			// collapsing lexically to the parent bind.
			name: "ChdirDotDotAfterMissing",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--chdir", "ROOT/real/missing/.."},
			want: "/",
		},
		{
			// Supplied bind spellings match in command-line order before
			// resolved aliases.
			name: "BindSymlinkBeforeRootChdirResolved",
			args: []string{"--ro-bind", "ROOT/current", "/work", "--ro-bind", "/", "/", "--chdir", "ROOT/real/child"},
			want: "ROOT/real/child",
		},
		{
			name: "BindSymlinkBeforeRootChdirTyped",
			args: []string{"--ro-bind", "ROOT/current", "/work", "--ro-bind", "/", "/", "--chdir", "ROOT/current/child"},
			want: "/work/child",
		},
		{
			name: "BindDotDotAfterSymlinkBeforeRootChdirResolved",
			args: []string{"--ro-bind", "ROOT/deep/..", "/work", "--ro-bind", "/", "/", "--chdir", "ROOT/real/child"},
			want: "ROOT/real/child",
		},
		{
			name: "BindSymlinkBeforeRealChdirResolved",
			args: []string{"--ro-bind", "ROOT/current", "/first", "--ro-bind", "ROOT/real", "/second", "--chdir", "ROOT/real/child"},
			want: "/second/child",
		},
		{
			name: "BindRealBeforeSymlinkChdirTyped",
			args: []string{"--ro-bind", "ROOT/real", "/first", "--bind", "ROOT/current", "/second", "--chdir", "ROOT/current/child"},
			want: "/second/child",
		},
		{
			name: "BindSymlinkBeforeRealImplicitCWD",
			dir:  "ROOT/real/child",
			args: []string{"--ro-bind", "ROOT/current", "/snapshot", "--bind", "ROOT/real", "/work"},
			want: "/work/child",
		},
		{
			name: "BindSymlinkToRootBeforeRealChdir",
			args: []string{"--ro-bind", "ROOT/rootlink", "/opt", "--bind", "ROOT/real", "/work", "--chdir", "ROOT/real/child"},
			want: "/work/child",
		},
		{
			name: "BindSymlinkNestedBeforeRootChdirResolved",
			args: []string{"--ro-bind", "ROOT/current", "/work", "--ro-bind", "ROOT/other", "/work/child", "--ro-bind", "/", "/", "--chdir", "ROOT/real/child/cur"},
			want: "ROOT/real/child/cur",
		},
		{
			name: "BindSymlinkNestedBeforeRootChdirTyped",
			args: []string{"--ro-bind", "ROOT/current", "/work", "--ro-bind", "ROOT/other", "/work/child", "--ro-bind", "/", "/", "--chdir", "ROOT/current/child/cur"},
			want: "/work/child/cur",
		},
		{
			// Leading ".." resolves against the physical working directory and
			// leaves the missing suffix for the sandbox.
			name: "RelativeDotDotChdirToMissing",
			dir:  "ROOT/real/child",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--tmpfs", "/work/build", "--chdir", "../build"},
			want: "/work/build",
		},
		{
			name: "RelativeDotDotChdirToMissingNested",
			dir:  "ROOT/real/child",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--tmpfs", "/work/build", "--chdir", "../build/sub"},
			want: "/work/build/sub",
		},
		{
			name: "RelativeDoubleDotDotChdirToMissing",
			dir:  "ROOT/real/child/hostrel",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--tmpfs", "/work/build", "--chdir", "../../build"},
			want: "/work/build",
		},
		{
			name: "RelativeDotDotChdirToMissingFromSymlinkedPWD",
			dir:  "ROOT/deep",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--tmpfs", "/work/build", "--chdir", "../build"},
			want: "/work/build",
		},
		{
			name: "RelativeDotDotChdirToMissingPrefersSuppliedBind",
			dir:  "ROOT/real/child",
			args: []string{"--ro-bind", "ROOT/current", "/snapshot", "--bind", "ROOT/real", "/work", "--tmpfs", "/work/build", "--chdir", "../build"},
			want: "/work/build",
		},
		{
			// Suffix after ".." stays unresolved so the sandbox looks up cur
			// under the nested bind.
			name: "RelativeDotDotChdirBelowNestedBind",
			dir:  "ROOT/real/child/hostrel",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--ro-bind", "ROOT/other", "/work/child", "--chdir", "../cur"},
			want: "/work/child/cur",
		},
		{
			name: "ChdirSymlinkDotDotToMissing",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--tmpfs", "/work/build", "--chdir", "ROOT/current/child/../build"},
			want: "/work/build",
		},
		{
			name: "ChdirDeepSymlinkDotDotToMissing",
			args: []string{"--ro-bind", "ROOT/current", "/work", "--tmpfs", "/work/build", "--chdir", "ROOT/deep/../build"},
			want: "/work/build",
		},
		{
			name: "ChdirThroughSymlinkToMissing",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--tmpfs", "/work/build", "--chdir", "ROOT/current/build"},
			want: "/work/build",
		},
		{
			name: "RelativeDotDotThroughSymlinkToMissing",
			dir:  "ROOT/real/child",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--tmpfs", "/work/build", "--chdir", "../../current/build"},
			want: "/work/build",
		},
		{
			// Symlink above the bind resolves into the bind, leaving symlinks
			// and overlaid entries below the bind for the sandbox.
			name: "ChdirThroughSymlinkAboveNestedBind",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--ro-bind", "ROOT/other", "/work/child", "--chdir", "ROOT/current/child/cur"},
			want: "/work/child/cur",
		},
		{
			name: "RelativeDotDotThroughSymlinkAboveNestedBind",
			dir:  "ROOT/real/child",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--ro-bind", "ROOT/other", "/work/child", "--chdir", "../../current/child/cur"},
			want: "/work/child/cur",
		},
		{
			name: "ChdirThroughSymlinkToSymlinkOutsideBinds",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--chdir", "ROOT/current/abs"},
			want: "/work/abs",
		},
		{
			name: "ChdirThroughSymlinkOverHostFile",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--tmpfs", "/work/file", "--chdir", "ROOT/current/file/sub"},
			want: "/work/file/sub",
		},
		{
			// A relative SRC keeps its $PWD spelling, so the working
			// directory maps to its bind before the root bind.
			name: "RelativeDotBindBeforeRootFromSymlinkedPWD",
			dir:  "ROOT/current",
			args: []string{"--bind", ".", "/work", "--ro-bind", "/", "/"},
			want: "/work",
		},
		{
			name: "RelativeDotBindBeforeRootChdirFromSymlinkedPWD",
			dir:  "ROOT/current",
			args: []string{"--bind", ".", "/work", "--ro-bind", "/", "/", "--chdir", "child"},
			want: "/work/child",
		},
		{
			name: "RelativeDotDotBindBeforeRootChdirFromSymlinkedPWD",
			dir:  "ROOT/deep",
			args: []string{"--bind", "../child", "/work", "--ro-bind", "/", "/", "--chdir", "../child"},
			want: "/work",
		},
		{
			// Only the getcwd(2) spelling of "." contains the physical
			// path that ".." reaches, and the root bind's SRC as given
			// contains it, so the root bind wins.
			name: "RelativeDotBindBeforeRootDotDotChdirFromSymlinkedPWD",
			dir:  "ROOT/current",
			args: []string{"--bind", ".", "/work", "--ro-bind", "/", "/", "--chdir", "../real/child"},
			want: "ROOT/real/child",
		},
		{
			name: "RelativeDotBindBeforeRootPhysicalChdirFromSymlinkedPWD",
			dir:  "ROOT/current",
			args: []string{"--bind", ".", "/work", "--ro-bind", "/", "/", "--chdir", "ROOT/real/child"},
			want: "ROOT/real/child",
		},
		{
			// No SRC as given contains the path that ".." reaches. The
			// getcwd(2) spelling of "." does, and wins over the resolved
			// source of the earlier symlink bind.
			name: "RelativeDotBindAfterSymlinkBindDotDotChdirFromSymlinkedPWD",
			dir:  "ROOT/current",
			args: []string{"--ro-bind", "ROOT/deep", "/snapshot", "--bind", ".", "/work", "--chdir", "../real/child"},
			want: "/work/child",
		},
		{
			name: "RelativeDotBindAfterSymlinkBindPhysicalChdirFromSymlinkedPWD",
			dir:  "ROOT/deep",
			args: []string{"--ro-bind", "ROOT/current", "/snapshot", "--bind", ".", "/work", "--chdir", "ROOT/real/child/hostrel"},
			want: "/work/hostrel",
		},
		{
			// The later bind's SRC as given contains --chdir, so it wins
			// over the getcwd(2) spelling of "." from a symlinked $PWD,
			// as it does when the first SRC is $PWD itself.
			name: "RelativeDotBindBeforeChdirBindFromSymlinkedPWD",
			dir:  "ROOT/current",
			args: []string{"--ro-bind", ".", "/src", "--bind", "ROOT/real/child", "/out", "--chdir", "ROOT/real/child"},
			want: "/out",
		},
		{
			name: "PWDBindBeforeChdirBindFromSymlinkedPWD",
			dir:  "ROOT/current",
			args: []string{"--ro-bind", "ROOT/current", "/src", "--bind", "ROOT/real/child", "/out", "--chdir", "ROOT/real/child"},
			want: "/out",
		},
		{
			name: "RelativeDotBindBeforeChdirBindBelowFromSymlinkedPWD",
			dir:  "ROOT/current",
			args: []string{"--ro-bind", ".", "/src", "--bind", "ROOT/real/child", "/out", "--chdir", "ROOT/real/child/hostrel"},
			want: "/out/hostrel",
		},
		{
			// A relative --chdir keeps the $PWD spelling, which "." as
			// given contains.
			name: "RelativeDotBindBeforeRelativeChdirBindFromSymlinkedPWD",
			dir:  "ROOT/current",
			args: []string{"--ro-bind", ".", "/src", "--bind", "ROOT/real/child", "/out", "--chdir", "child"},
			want: "/src/child",
		},
		{
			// No ".." in --chdir follows a symlink, so --chdir cleaned as
			// text names the same directory and keeps the bind of that
			// spelling.
			name: "ChdirDotDotNotAfterSymlinkKeepsSymlinkBind",
			args: []string{"--bind", "ROOT/current", "/work", "--ro-bind", "/", "/", "--chdir", "ROOT/current/child/.."},
			want: "/work",
		},
		{
			name: "RelativeChdirDotDotNotAfterSymlinkFromSymlinkedPWD",
			dir:  "ROOT/current",
			args: []string{"--bind", ".", "/work", "--ro-bind", "/", "/", "--chdir", "child/.."},
			want: "/work",
		},
		{
			name: "RelativeChdirDotDotSuffixNotAfterSymlinkFromSymlinkedPWD",
			dir:  "ROOT/current",
			args: []string{"--bind", ".", "/work", "--ro-bind", "/", "/", "--chdir", "child/../child/hostrel"},
			want: "/work/child/hostrel",
		},
		{
			// A $PWD with "//" or a trailing "/" still names the working
			// directory without "..", so its spelling is used.
			name: "ImplicitCWDPrefersDoubleSlashPWDSpelling",
			dir:  "ROOT/deep",
			pwd:  "/ROOT/deep",
			args: []string{"--bind", "ROOT/deep", "/work", "--ro-bind", "ROOT/real", "/sources"},
			want: "/work",
		},
		{
			name: "RelativeChdirPrefersTrailingSlashPWDSpelling",
			dir:  "ROOT/deep",
			pwd:  "ROOT/deep/",
			args: []string{"--bind", "ROOT/deep", "/work", "--ro-bind", "ROOT/real", "/sources", "--chdir", "hostrel"},
			want: "/work/hostrel",
		},
		{
			name: "RelativeChdirDotDotAfterMissing",
			dir:  "ROOT/real/child",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--chdir", "missing/.."},
			want: "/",
		},
		{
			name: "RelativeChdirDotDotAfterMissingWithSuffix",
			dir:  "ROOT/real/child",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--tmpfs", "/work/build", "--chdir", "missing/../build"},
			want: "/",
		},
		{
			name: "ChdirProcfsLinkWithMissingSuffix",
			dir:  "ROOT/real/child",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--chdir", "/proc/self/cwd/missing"},
			want: "/",
		},
		{
			// A relative --chdir with ".." resolves from getcwd(2), not
			// symlinked $PWD.
			name: "RelativeChdirDotDotFromSymlinkedPWD",
			dir:  "ROOT/deep",
			args: []string{"--ro-bind", "/", "/", "--chdir", ".."},
			want: "ROOT/real",
		},
		{
			name: "RelativeChdirToTmpfsFromSymlinkedPWD",
			dir:  "ROOT/deep",
			args: []string{"--ro-bind", "ROOT/real/child", "/work", "--tmpfs", "/work/build", "--chdir", "build"},
			want: "/work/build",
		},
		{
			name: "RelativeChdirBelowNestedBindFromSymlinkedPWD",
			dir:  "ROOT/current",
			args: []string{"--ro-bind", "ROOT/real", "/work", "--ro-bind", "ROOT/other", "/work/child", "--chdir", "child/cur"},
			want: "/work/child/cur",
		},
		{
			name:    "ClearEnvChdirThroughSymlinkBind",
			args:    []string{"--ro-bind", "ROOT/current", "/work", "--chdir", "ROOT/current/child", "--clearenv"},
			want:    "/work/child",
			wantEnv: []string{"PWD=/work/child"},
		},
		{
			name:    "ClearEnvRelativeDotDotChdirToMissing",
			dir:     "ROOT/real/child",
			args:    []string{"--ro-bind", "ROOT/real", "/work", "--tmpfs", "/work/build", "--chdir", "../build", "--clearenv"},
			want:    "/work/build",
			wantEnv: []string{"PWD=/work/build"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			for _, dir := range []string{"real/child/hostrel", "other"} {
				if err := os.MkdirAll(filepath.Join(root, dir), 0755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(root, "real", "file"), nil, 0600); err != nil {
				t.Fatal(err)
			}
			for link, target := range map[string]string{
				"current":        "real",
				"deep":           "real/child",
				"rootlink":       "/",
				"real/abs":       filepath.Join(root, "other"),
				"real/deep":      "child/hostrel",
				"real/child/cur": "hostrel",
			} {
				if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
					t.Fatal(err)
				}
			}
			expand := func(s string) string { return strings.ReplaceAll(s, "ROOT", root) }
			if tc.dir != "" {
				t.Chdir(expand(tc.dir))
			}
			if tc.pwd != "" {
				t.Setenv("PWD", expand(tc.pwd))
			}
			var args []string
			for _, arg := range tc.args {
				args = append(args, expand(arg))
			}
			cfg, err := parseBwrapArgs(append(args, "true"))
			if err != nil {
				t.Fatalf("parseBwrapArgs(%q) failed: %v", args, err)
			}
			got, err := cfg.mapCWD()
			if err != nil {
				t.Fatalf("mapCWD() failed: %v", err)
			}
			if want := expand(tc.want); got != want {
				t.Errorf("mapCWD() = %q, want %q", got, want)
			}
			if tc.wantEnv != nil {
				if diff := cmp.Diff(tc.wantEnv, cfg.Env); diff != "" {
					t.Errorf("Env mismatch (-want +got):\n%s", diff)
				}
			}
		})
	}
}

// TestHostDirMake checks that --dir applies its rules to the host
// directory.
func TestHostDirMake(t *testing.T) {
	// bubblewrap clears its umask while it sets up the sandbox, so a
	// restrictive one must not change the modes below.
	oldMask := unix.Umask(077)
	t.Cleanup(func() { unix.Umask(oldMask) })

	tests := []struct {
		name string
		// setup prepares the host directory root and returns the --dir path
		// under it, relative to root.
		setup func(t *testing.T, root string) string
		ro    bool
		perms uint32
		// wantMode is the mode of the directory afterwards, 0 when no directory
		// may exist at the path.
		wantMode os.FileMode
		// wantParentMode is the mode of the directory's parent afterwards.
		wantParentMode os.FileMode
		errContains    string
	}{
		{
			name:           "Creates",
			setup:          func(t *testing.T, root string) string { return "new" },
			perms:          0755,
			wantMode:       0755,
			wantParentMode: 0700,
		},
		{
			name:           "CreatesWithPerms",
			setup:          func(t *testing.T, root string) string { return "new" },
			perms:          0710,
			wantMode:       0710,
			wantParentMode: 0700,
		},
		{
			name:           "CreatesWithStickyBit",
			setup:          func(t *testing.T, root string) string { return "new" },
			perms:          01777,
			wantMode:       0777 | os.ModeSticky,
			wantParentMode: 0700,
		},
		{
			// mkdir(2) passes a parent's setgid bit on to the new directory.
			name: "CreatesUnderSetgidParent",
			setup: func(t *testing.T, root string) string {
				if err := os.Chmod(root, 0700|os.ModeSetgid); err != nil {
					t.Fatal(err)
				}
				return "new"
			},
			perms:          0755,
			wantMode:       0755 | os.ModeSetgid,
			wantParentMode: 0700,
		},
		{
			// Parents get 0755, less the group and other bits the directory
			// itself withholds.
			name:           "CreatesParents",
			setup:          func(t *testing.T, root string) string { return "a/b/c" },
			perms:          0750,
			wantMode:       0750,
			wantParentMode: 0750,
		},
		{
			name:           "CreatesPrivateParents",
			setup:          func(t *testing.T, root string) string { return "a/b/c" },
			perms:          0700,
			wantMode:       0700,
			wantParentMode: 0700,
		},
		{
			// An existing directory keeps its mode and contents.
			name: "Exists",
			setup: func(t *testing.T, root string) string {
				mkdirMode(t, filepath.Join(root, "keep"), 0711)
				if err := os.WriteFile(filepath.Join(root, "keep", "marker"), nil, 0600); err != nil {
					t.Fatal(err)
				}
				return "keep"
			},
			perms:          0755,
			wantMode:       0711,
			wantParentMode: 0700,
		},
		{
			name: "ExistsUnderReadOnlyBind",
			setup: func(t *testing.T, root string) string {
				mkdirMode(t, filepath.Join(root, "keep"), 0711)
				return "keep"
			},
			ro:             true,
			perms:          0755,
			wantMode:       0711,
			wantParentMode: 0700,
		},
		{
			name:           "MissingUnderReadOnlyBind",
			setup:          func(t *testing.T, root string) string { return "new" },
			ro:             true,
			perms:          0755,
			wantParentMode: 0700,
			errContains:    "read-only file system",
		},
		{
			name: "ExistsAsFile",
			setup: func(t *testing.T, root string) string {
				if err := os.WriteFile(filepath.Join(root, "file"), nil, 0600); err != nil {
					t.Fatal(err)
				}
				return "file"
			},
			perms:          0755,
			wantParentMode: 0700,
			errContains:    "not a directory",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Chmod(root, 0700); err != nil {
				t.Fatal(err)
			}
			rel := tc.setup(t, root)
			path := filepath.Join(root, rel)
			d := HostDir{
				Dest:     filepath.Join("/mnt", rel),
				Path:     path,
				ReadOnly: tc.ro,
				Perms:    tc.perms,
			}

			err := d.make(-1, -1)
			if tc.errContains != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errContains) {
					t.Fatalf("make() = %v, want error containing %q", err, tc.errContains)
				}
			} else if err != nil {
				t.Fatalf("make() = %v, want nil", err)
			}

			info, err := os.Stat(path)
			if tc.wantMode == 0 {
				if err == nil && info.IsDir() {
					t.Errorf("%q is a directory, want none", path)
				}
			} else if err != nil {
				t.Errorf("os.Stat(%q) = %v, want a directory", path, err)
			} else if !info.IsDir() || info.Mode()&(os.ModePerm|os.ModeSticky|os.ModeSetgid) != tc.wantMode {
				t.Errorf("%q is %v, want a directory with mode %v", path, info.Mode(), tc.wantMode)
			}
			if tc.name == "Exists" {
				if _, err := os.Stat(filepath.Join(path, "marker")); err != nil {
					t.Errorf("existing directory lost its contents: %v", err)
				}
			}
			parent, err := os.Stat(filepath.Dir(path))
			if err != nil {
				t.Fatal(err)
			}
			if got := parent.Mode() & os.ModePerm; got != tc.wantParentMode {
				t.Errorf("parent of %q has mode %v, want %v", path, got, tc.wantParentMode)
			}
		})
	}
}

// mkdirMode creates the directory path with exactly mode, whatever the umask.
func mkdirMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Mkdir(path, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}
