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
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/specutils"
)

// newRunRootDir returns a runtime root directory, deleted at test cleanup.
func newRunRootDir(t *testing.T) string {
	t.Helper()
	runRootDir := t.TempDir()
	t.Cleanup(func() { specutils.UnmountNullNetNS(runRootDir) })
	return runRootDir
}

func TestEnvVars(t *testing.T) {
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatalf("failed to configure exe path: %v", err)
	}

	stop := testutil.StartReaper()
	defer stop()

	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get cwd: %v", err)
	}

	hostEnvVar := "BWRAP_TEST_ENV_VAR"
	hostEnvVal := "BWRAP_TEST_ENV_VALUE"

	baseEnv := []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/root",
	}

	tests := []struct {
		name      string
		bwrapArgs []string
		wantEnv   []string
	}{
		{
			name: "SetEnv",
			bwrapArgs: []string{
				"--ro-bind", "/", "/",
				"--setenv", "FOO", "bar",
				"--",
				"/usr/bin/env",
			},
			wantEnv: append(baseEnv, hostEnvVar+"="+hostEnvVal, "FOO=bar"),
		},
		{
			name: "ResetEnv",
			bwrapArgs: []string{
				"--ro-bind", "/", "/",
				"--setenv", hostEnvVar, "bar",
				"--",
				"/usr/bin/env",
			},
			wantEnv: append(baseEnv, hostEnvVar+"=bar"),
		},
		{
			name: "ClearEnv",
			bwrapArgs: []string{
				"--ro-bind", "/", "/",
				"--clearenv",
				"--setenv", "FOO", "bar",
				"--",
				"/usr/bin/env",
			},
			wantEnv: []string{"PWD=" + cwd, "FOO=bar", "HOME=/root"},
		},
		{
			name: "UnsetEnv",
			bwrapArgs: []string{
				"--ro-bind", "/", "/",
				"--unsetenv", hostEnvVar,
				"--",
				"/usr/bin/env",
			},
			wantEnv: baseEnv,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runRootDir := newRunRootDir(t)

			args := append([]string{
				"--root", runRootDir,
				"bwrap",
			}, tc.bwrapArgs...)

			cmd := exec.Command(specutils.ExePath, args...)
			cmd.Env = append(baseEnv, hostEnvVar+"="+hostEnvVal)

			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := testutil.RunCmd(cmd); err != nil {
				t.Fatalf("runsc bwrap failed: %v\nStderr: %s", err, stderr.String())
			}

			actualEnv := strings.Split(strings.TrimSpace(stdout.String()), "\n")

			// 2. Sort both slices alphabetically so order is 100% ignored!
			slices.Sort(tc.wantEnv)
			slices.Sort(actualEnv)

			if diff := cmp.Diff(tc.wantEnv, actualEnv); diff != "" {
				t.Errorf("runsc bwrap env mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestBind(t *testing.T) {
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat("/mnt"); err != nil || !info.IsDir() {
		t.Fatalf("bind destination /mnt is not a directory: %v", err)
	}
	stop := testutil.StartReaper()
	defer stop()

	workDir := t.TempDir()
	const contents = "bind mount contents\n"
	if err := os.WriteFile(filepath.Join(workDir, "input"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(specutils.ExePath,
		"--root", newRunRootDir(t), "bwrap",
		"--ro-bind", "/", "/", "--bind", workDir, "/mnt",
		"--", "/bin/sh", "-ec", "cat /mnt/input; cp /mnt/input /mnt/output")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("runsc bwrap failed: %v\nStderr: %s", err, stderr.String())
	}
	if got := stdout.String(); got != contents {
		t.Errorf("bind mount contents = %q, want %q", got, contents)
	}
	output, err := os.ReadFile(filepath.Join(workDir, "output"))
	if err != nil {
		t.Fatal(err)
	}
	if string(output) != contents {
		t.Errorf("written bind mount contents = %q, want %q", output, contents)
	}
}

// TestBindTry checks that --bind-try and --ro-bind-try mount an existing SRC
// and skip a missing one.
func TestBindTry(t *testing.T) {
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatalf("failed to configure exe path: %v", err)
	}
	for _, dir := range []string{"/mnt", "/opt"} {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			t.Fatalf("bind destination %s is not a directory: %v", dir, err)
		}
	}
	stop := testutil.StartReaper()
	defer stop()

	workDir := t.TempDir()
	const contents = "bind-try contents\n"
	if err := os.WriteFile(filepath.Join(workDir, "input"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	// keep holds a file that a skipped mount at /mnt/keep must leave visible.
	if err := os.Mkdir(filepath.Join(workDir, "keep"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "keep", "marker"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(workDir, "missing")
	cmd := exec.Command(specutils.ExePath,
		"--root", newRunRootDir(t), "bwrap",
		"--ro-bind", "/", "/",
		"--bind-try", workDir, "/mnt",
		"--bind-try", missing, "/mnt/keep",
		"--ro-bind-try", missing, "/mnt/keep",
		// A skipped mount creates no mount point on the host.
		"--bind-try", missing, "/mnt/newdest",
		// --dir creates newdir on the host, so the mount at /opt is kept.
		"--dir", "/mnt/newdir",
		"--ro-bind-try", filepath.Join(workDir, "newdir"), "/opt",
		"--", "/bin/sh", "-ec",
		"cat /mnt/input; cp /mnt/input /mnt/output; test -e /mnt/keep/marker; "+
			"touch /mnt/newdir/probe; test -e /opt/probe; ! touch /opt/denied 2>/dev/null")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := testutil.RunCmd(cmd); err != nil {
		t.Fatalf("runsc bwrap failed: %v\nStderr: %s", err, stderr.String())
	}
	if got := stdout.String(); got != contents {
		t.Errorf("bind mount contents = %q, want %q", got, contents)
	}
	if output, err := os.ReadFile(filepath.Join(workDir, "output")); err != nil {
		t.Errorf("--bind-try mount is not writable: %v", err)
	} else if string(output) != contents {
		t.Errorf("written bind mount contents = %q, want %q", output, contents)
	}
	// runsc parses the leading flags with Go's flag package before the bwrap
	// parser runs, so check that a command line can start with each -try flag.
	for _, name := range []string{"--bind-try", "--ro-bind-try"} {
		cmd := exec.Command(specutils.ExePath,
			"--root", newRunRootDir(t), "bwrap",
			name, missing, "/mnt",
			"--ro-bind", "/", "/",
			"--", "/bin/true")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := testutil.RunCmd(cmd); err != nil {
			t.Errorf("runsc bwrap %s failed: %v\nStderr: %s", name, err, stderr.String())
		}
	}
	for _, path := range []string{missing, filepath.Join(workDir, "newdest")} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s exists after the run: %v", path, err)
		}
	}
	if _, err := os.Stat(filepath.Join(workDir, "newdir", "denied")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("--ro-bind-try mount is writable: %v", err)
	}
}

// TestBindTrySymlinks checks that a -try mount whose SRC goes through a
// symlink shows the directory that SRC resolves to.
func TestBindTrySymlinks(t *testing.T) {
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatalf("failed to configure exe path: %v", err)
	}
	for _, dir := range []string{"/mnt", "/opt"} {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			t.Fatalf("bind destination %s is not a directory: %v", dir, err)
		}
	}
	stop := testutil.StartReaper()
	defer stop()

	workDir := t.TempDir()
	for _, dir := range []string{"releases/v1", "real"} {
		if err := os.MkdirAll(filepath.Join(workDir, dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(workDir, "secret"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{"current": "releases/v1", "alias": "real"} {
		if err := os.Symlink(target, filepath.Join(workDir, link)); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("DotDotAfterSymlink", func(t *testing.T) {
		// current/.. is releases, which holds v1 but not secret.
		cmd := exec.Command(specutils.ExePath,
			"--root", newRunRootDir(t), "bwrap",
			"--ro-bind", "/", "/",
			"--ro-bind-try", filepath.Join(workDir, "current")+"/..", "/opt",
			"--", "/bin/sh", "-ec", "test -d /opt/v1; test ! -e /opt/secret")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := testutil.RunCmd(cmd); err != nil {
			t.Fatalf("runsc bwrap failed: %v\nStderr: %s", err, stderr.String())
		}
	})

	t.Run("SourceFromDirThroughSymlink", func(t *testing.T) {
		// alias/new is the directory that --dir creates, so the read-only
		// mount stays on top of it.
		cmd := exec.Command(specutils.ExePath,
			"--root", newRunRootDir(t), "bwrap",
			"--ro-bind", "/", "/",
			"--bind", filepath.Join(workDir, "real"), "/mnt",
			"--dir", "/mnt/new",
			"--ro-bind-try", filepath.Join(workDir, "alias", "new"), "/mnt/new",
			"--", "/bin/sh", "-c", "touch /mnt/new/probe 2>&1; echo status=$?")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := testutil.RunCmd(cmd); err != nil {
			t.Fatalf("runsc bwrap failed: %v\nStderr: %s", err, stderr.String())
		}
		if got := stdout.String(); !strings.Contains(got, "Read-only file system") || strings.Contains(got, "status=0") {
			t.Errorf("touch in --ro-bind-try mount: %q, want EROFS", got)
		}
		entries, err := os.ReadDir(filepath.Join(workDir, "real", "new"))
		if err != nil {
			t.Fatalf("--dir did not create the host directory: %v", err)
		}
		if len(entries) != 0 {
			t.Errorf("host directory has entries %v, want none", entries)
		}
	})
}

// TestChdirThroughSymlink checks that a host working directory whose path
// goes through a symlink starts the command in the sandbox path of the bind
// that contains it. If a SRC as given contains an explicit --chdir path, the
// sandbox looks up the rest of that path with its own mounts.
func TestChdirThroughSymlink(t *testing.T) {
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatalf("failed to configure exe path: %v", err)
	}
	stop := testutil.StartReaper()
	defer stop()

	workDir := t.TempDir()
	for file, contents := range map[string]string{
		"real/child/marker":                 "marker contents\n",
		"project/build/host-release/marker": "host-release\n",
		"release/sandbox-release/marker":    "sandbox-release\n",
	} {
		path := filepath.Join(workDir, file)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(workDir, "real", "src"), 0755); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{
		"current":               "real",
		"project/build/current": "host-release",
		"release/current":       "sandbox-release",
	} {
		if err := os.Symlink(target, filepath.Join(workDir, link)); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(workDir, "current")
	realDir := filepath.Join(workDir, "real")
	project := filepath.Join(workDir, "project")
	// The sandbox root is a tmpfs, so no other bind contains the working
	// directory. The -try binds skip the directories that the host does not
	// have.
	systemBinds := []string{
		"--ro-bind-try", "/usr", "/usr",
		"--ro-bind-try", "/bin", "/bin",
		"--ro-bind-try", "/lib", "/lib",
		"--ro-bind-try", "/lib64", "/lib64",
	}
	for _, tc := range []struct {
		name string
		// dir is the working directory of runsc, if set.
		dir    string
		args   []string
		script string
		want   string
	}{
		{
			name:   "Chdir",
			args:   []string{"--ro-bind", link, "/work", "--chdir", filepath.Join(link, "child")},
			script: "pwd -P; cat marker",
			want:   "/work/child\nmarker contents\n",
		},
		{
			name:   "ImplicitCWD",
			dir:    filepath.Join(link, "child"),
			args:   []string{"--ro-bind", link, "/work"},
			script: "pwd -P; cat marker",
			want:   "/work/child\nmarker contents\n",
		},
		{
			// The second bind hides project/build, so build/current is
			// the symlink in the release tree.
			name: "ChdirBelowNestedBind",
			args: []string{
				"--ro-bind", project, "/work",
				"--ro-bind", filepath.Join(workDir, "release"), "/work/build",
				"--chdir", filepath.Join(project, "build", "current"),
			},
			script: "pwd -P; cat marker; cat /work/build/current/marker",
			want:   "/work/build/sandbox-release\nsandbox-release\nsandbox-release\n",
		},
		{
			// The host has no real/build directory.
			name:   "ChdirToTmpfs",
			args:   []string{"--ro-bind", link, "/work", "--tmpfs", "/work/build", "--chdir", filepath.Join(link, "build")},
			script: "pwd -P; touch probe; test -f /work/build/probe",
			want:   "/work/build\n",
		},
		{
			// The leading ".." reaches real, and the sandbox provides build.
			name:   "RelativeDotDotChdirToTmpfs",
			dir:    filepath.Join(realDir, "src"),
			args:   []string{"--ro-bind", realDir, "/work", "--tmpfs", "/work/build", "--chdir", "../build"},
			script: "pwd -P; touch probe; test -f /work/build/probe",
			want:   "/work/build\n",
		},
		{
			// Supplied bind spellings match before resolved aliases, so the
			// writable bind at /work wins over the read-only symlink bind.
			name: "ChdirPrefersSuppliedBindSpelling",
			args: []string{
				"--ro-bind", link, "/snapshot",
				"--bind", realDir, "/work",
				"--chdir", filepath.Join(realDir, "src"),
			},
			script: "pwd -P; touch artifact; test -f /work/src/artifact",
			want:   "/work/src\n",
		},
		{
			// $PWD spells the working directory through the symlink, so
			// the writable bind of that spelling wins over the broader
			// read-only bind that contains the physical path.
			name:   "ImplicitCWDPrefersPWDSpelling",
			dir:    link,
			args:   []string{"--bind", link, "/work", "--ro-bind", workDir, "/sources"},
			script: "pwd -P; touch pwd-probe; test -f /work/pwd-probe",
			want:   "/work\n",
		},
		{
			name:   "RelativeChdirPrefersPWDSpelling",
			dir:    link,
			args:   []string{"--bind", link, "/work", "--ro-bind", workDir, "/sources", "--chdir", "src"},
			script: "pwd -P; touch pwd-probe; test -f /work/src/pwd-probe",
			want:   "/work/src\n",
		},
		{
			// The writable bind's SRC as given contains --chdir, so it
			// wins over the getcwd(2) spelling of "." from a symlinked
			// $PWD, as it does when the first SRC is $PWD itself.
			name:   "ChdirPrefersBindSpellingOverPhysicalDot",
			dir:    link,
			args:   []string{"--ro-bind", ".", "/src", "--bind", filepath.Join(realDir, "src"), "/out", "--chdir", filepath.Join(realDir, "src")},
			script: "pwd -P; touch probe; test -f /out/probe",
			want:   "/out\n",
		},
		{
			// No ".." in --chdir follows a symlink, so the $PWD spelling
			// of --chdir names the same directory and keeps the writable
			// bind of ".".
			name:   "RelativeChdirDotDotPrefersPWDSpelling",
			dir:    link,
			args:   []string{"--bind", ".", "/work", "--ro-bind", workDir, "/sources", "--chdir", "src/.."},
			script: "pwd -P; touch dotdot-probe; test -f /work/dotdot-probe",
			want:   "/work\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--root", newRunRootDir(t), "bwrap"}, systemBinds...)
			args = append(args, tc.args...)
			args = append(args, "--", "/bin/sh", "-ec", tc.script)
			cmd := exec.Command(specutils.ExePath, args...)
			if tc.dir != "" {
				cmd.Dir = tc.dir
				for _, e := range os.Environ() {
					if !strings.HasPrefix(e, "PWD=") {
						cmd.Env = append(cmd.Env, e)
					}
				}
				cmd.Env = append(cmd.Env, "PWD="+tc.dir)
			}
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := testutil.RunCmd(cmd); err != nil {
				t.Fatalf("runsc bwrap failed: %v\nStdout: %s\nStderr: %s", err, stdout.String(), stderr.String())
			}
			if got := stdout.String(); got != tc.want {
				t.Errorf("output = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestBindSourceLookup checks the host files that bind mounts show when the
// lookup of SRC goes through bind mounts, procfs links, or directories that
// the caller cannot search.
func TestBindSourceLookup(t *testing.T) {
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatalf("failed to configure exe path: %v", err)
	}
	for _, dir := range []string{"/mnt", "/opt", "/srv"} {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			t.Fatalf("bind destination %s is not a directory: %v", dir, err)
		}
	}
	stop := testutil.StartReaper()
	defer stop()

	// bindMount mounts src at dst until the test ends.
	bindMount := func(t *testing.T, src, dst string) {
		t.Helper()
		if err := unix.Mount(src, dst, "", unix.MS_BIND, ""); err != nil {
			t.Fatalf("bind mount %s at %s: %v", src, dst, err)
		}
		t.Cleanup(func() {
			if err := unix.Unmount(dst, unix.MNT_DETACH); err != nil {
				t.Errorf("unmount %s: %v", dst, err)
			}
		})
	}

	t.Run("SourceFromDirThroughBindMount", func(t *testing.T) {
		// alias is a bind mount of real, so alias/new is the directory that
		// --dir creates, and the read-only mount stays on top of it.
		workDir := t.TempDir()
		real, alias := filepath.Join(workDir, "real"), filepath.Join(workDir, "alias")
		for _, dir := range []string{real, alias} {
			if err := os.Mkdir(dir, 0755); err != nil {
				t.Fatal(err)
			}
		}
		bindMount(t, real, alias)
		cmd := exec.Command(specutils.ExePath,
			"--root", newRunRootDir(t), "bwrap",
			"--ro-bind", "/", "/",
			"--bind", real, "/mnt",
			"--dir", "/mnt/new",
			"--ro-bind-try", filepath.Join(alias, "new"), "/mnt/new",
			"--", "/bin/sh", "-c", "touch /mnt/new/probe 2>&1; echo status=$?")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := testutil.RunCmd(cmd); err != nil {
			t.Fatalf("runsc bwrap failed: %v\nStderr: %s", err, stderr.String())
		}
		if got := stdout.String(); !strings.Contains(got, "Read-only file system") || strings.Contains(got, "status=0") {
			t.Errorf("touch in --ro-bind-try mount: %q, want EROFS", got)
		}
		entries, err := os.ReadDir(filepath.Join(real, "new"))
		if err != nil {
			t.Fatalf("--dir did not create the host directory: %v", err)
		}
		if len(entries) != 0 {
			t.Errorf("host directory has entries %v, want none", entries)
		}
	})

	t.Run("ProcLinkThroughBindMount", func(t *testing.T) {
		// A peer process has a private mount at the marker directory. peer
		// is a bind mount of the procfs directory of that process, so
		// peer/root is a procfs link on a mount whose parent is not procfs.
		workDir := t.TempDir()
		markerDir, peer := filepath.Join(workDir, "m"), filepath.Join(workDir, "peer")
		for _, dir := range []string{markerDir, peer} {
			if err := os.Mkdir(dir, 0755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(markerDir, "marker"), []byte("launcher"), 0644); err != nil {
			t.Fatal(err)
		}
		peerCmd := exec.Command("unshare", "--mount", "--propagation", "private", "/bin/sh", "-ec",
			fmt.Sprintf("mount -t tmpfs none %s; echo peer > %s/marker; exec sleep 600", markerDir, markerDir))
		if err := peerCmd.Start(); err != nil {
			t.Fatalf("failed to start the peer: %v", err)
		}
		t.Cleanup(func() {
			peerCmd.Process.Kill()
			peerCmd.Wait()
		})
		procDir := fmt.Sprintf("/proc/%d", peerCmd.Process.Pid)
		peerMarker := filepath.Join(procDir, "root", markerDir, "marker")
		for i := 0; ; i++ {
			if b, err := os.ReadFile(peerMarker); err == nil && string(b) == "peer\n" {
				break
			}
			if i == 100 {
				t.Fatalf("the peer did not mount its marker")
			}
			time.Sleep(100 * time.Millisecond)
		}
		bindMount(t, procDir, peer)
		for _, flag := range []string{"--ro-bind", "--ro-bind-try"} {
			cmd := exec.Command(specutils.ExePath,
				"--root", newRunRootDir(t), "bwrap",
				"--ro-bind", "/", "/",
				flag, filepath.Join(peer, "root", markerDir), "/opt",
				"--", "/bin/cat", "/opt/marker")
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := testutil.RunCmd(cmd)
			if strings.Contains(stdout.String(), "launcher") {
				t.Errorf("%s through a procfs link shows the marker of the launcher", flag)
			}
			if err == nil || !strings.Contains(stderr.String(), "procfs link") {
				t.Errorf("%s through a procfs link: got error %v, stderr %q, want a procfs link error", flag, err, stderr.String())
			}
		}
	})

	t.Run("SearchPermission", func(t *testing.T) {
		uid, err := strconv.ParseUint(os.Getenv("SUDO_UID"), 10, 32)
		if err != nil || uid == 0 {
			t.Skipf("SUDO_UID is not set to an unprivileged user: %v", err)
		}
		gid, err := strconv.ParseUint(os.Getenv("SUDO_GID"), 10, 32)
		if err != nil {
			t.Skipf("SUDO_GID is not set: %v", err)
		}
		// The user must be able to search workDir and data, but not locked.
		workDir, err := os.MkdirTemp("/tmp", "bwrap-search-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.RemoveAll(workDir); err != nil {
				t.Error(err)
			}
		})
		if err := os.Chmod(workDir, 0755); err != nil {
			t.Fatal(err)
		}
		for dir, mode := range map[string]os.FileMode{"data": 0755, "locked": 0} {
			if err := os.Mkdir(filepath.Join(workDir, dir), mode); err != nil {
				t.Fatal(err)
			}
		}
		for _, flag := range []string{"--ro-bind", "--ro-bind-try"} {
			cmd := exec.Command(specutils.ExePath, "bwrap",
				"--ro-bind", "/", "/",
				// filepath.Join would remove "locked/..".
				flag, workDir+"/locked/../data", "/opt",
				"--", "/bin/true")
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			err := testutil.RunCmd(cmd)
			if err == nil || !strings.Contains(stderr.String(), "Can't find source path") || !strings.Contains(stderr.String(), "permission denied") {
				t.Errorf("%s through a directory without search permission: got error %v, stderr %q, want EACCES", flag, err, stderr.String())
			}
		}
	})

	t.Run("SymlinkToRoot", func(t *testing.T) {
		// nested holds a file under a tmpfs mount. Only the mount of SRC
		// "/" includes the submounts of the host root. The mount without
		// submounts shows the file only if nested is on the root mount, so
		// workDir is in "/".
		workDir, err := os.MkdirTemp("/", "bwrap-test-")
		if err != nil {
			t.Skipf("no directory on the root mount: %v", err)
		}
		t.Cleanup(func() {
			if err := os.RemoveAll(workDir); err != nil {
				t.Error(err)
			}
		})
		nested := filepath.Join(workDir, "nested")
		if err := os.Mkdir(nested, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(nested, "under"), nil, 0644); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mount("none", nested, "tmpfs", 0, ""); err != nil {
			t.Fatalf("mount tmpfs at %s: %v", nested, err)
		}
		t.Cleanup(func() {
			if err := unix.Unmount(nested, unix.MNT_DETACH); err != nil {
				t.Errorf("unmount %s: %v", nested, err)
			}
		})
		if err := os.WriteFile(filepath.Join(nested, "marker"), nil, 0644); err != nil {
			t.Fatal(err)
		}
		rootLink := filepath.Join(workDir, "rootlink")
		if err := os.Symlink("/", rootLink); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(specutils.ExePath,
			"--root", newRunRootDir(t), "bwrap",
			"--ro-bind", "/", "/",
			"--ro-bind", "/", "/opt",
			"--ro-bind", rootLink, "/srv",
			"--", "/bin/sh", "-ec",
			fmt.Sprintf("test -e /opt%[1]s/marker; test ! -e /opt%[1]s/under; test -e /srv%[1]s/under; test ! -e /srv%[1]s/marker", nested))
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := testutil.RunCmd(cmd); err != nil {
			t.Fatalf("runsc bwrap failed: %v\nStderr: %s", err, stderr.String())
		}

		t.Run("RelativeSource", func(t *testing.T) {
			// $PWD spells the host root through rootlink, so a relative SRC
			// for the working directory mounts "/" without its submounts.
			cmd := exec.Command(specutils.ExePath,
				"--root", newRunRootDir(t), "bwrap",
				"--ro-bind", "/", "/",
				"--ro-bind", ".", "/srv",
				"--", "/bin/sh", "-ec",
				fmt.Sprintf("test -e /srv%[1]s/under; test ! -e /srv%[1]s/marker", nested))
			cmd.Dir = rootLink
			for _, e := range os.Environ() {
				if !strings.HasPrefix(e, "PWD=") {
					cmd.Env = append(cmd.Env, e)
				}
			}
			cmd.Env = append(cmd.Env, "PWD="+rootLink)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := testutil.RunCmd(cmd); err != nil {
				t.Fatalf("runsc bwrap failed: %v\nStderr: %s", err, stderr.String())
			}
		})
	})
}

func TestUserAndGroup(t *testing.T) {
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatalf("failed to configure exe path: %v", err)
	}

	stop := testutil.StartReaper()
	defer stop()

	tests := []struct {
		name      string
		bwrapArgs []string
		wantUID   string
		wantGID   string
	}{
		{
			name: "DefaultUser",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--",
				"/usr/bin/id", "-u",
			},
			wantUID: fmt.Sprintf("%d", os.Getuid()),
		},
		{
			name: "CustomUID",
			bwrapArgs: []string{
				"--unshare-user",
				"--uid", "12345",
				"--ro-bind", "/", "/",
				"--",
				"/usr/bin/id", "-u",
			},
			wantUID: "12345",
		},
		{
			name: "CustomGID",
			bwrapArgs: []string{
				"--unshare-user",
				"--gid", "54321",
				"--ro-bind", "/", "/",
				"--",
				"/usr/bin/id", "-g",
			},
			wantGID: "54321",
		},
		{
			name: "CustomUIDAndGID",
			bwrapArgs: []string{
				"--unshare-user",
				"--uid", "12345",
				"--gid", "54321",
				"--ro-bind", "/", "/",
				"--",
				"/usr/bin/id",
			},
			wantUID: "uid=12345",
			wantGID: "gid=54321",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runRootDir := newRunRootDir(t)

			args := append([]string{
				"--root", runRootDir,
				"bwrap",
			}, tc.bwrapArgs...)

			cmd := exec.Command(specutils.ExePath, args...)

			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr

			if err := testutil.RunCmd(cmd); err != nil {
				t.Fatalf("runsc bwrap failed: %v\nStderr: %s", err, stderr.String())
			}

			output := strings.TrimSpace(stdout.String())
			if tc.wantUID != "" && !strings.Contains(output, tc.wantUID) {
				t.Errorf("output = %q, want UID %q", output, tc.wantUID)
			}
			if tc.wantGID != "" && !strings.Contains(output, tc.wantGID) {
				t.Errorf("output = %q, want GID %q", output, tc.wantGID)
			}
		})
	}
}

// TODO: b/518882196 - Support joining existing user namespaces.
func TestUserns(t *testing.T) {
	t.Skip("Skipping userns joining due to runsc doesn't support joining existing user namespaces")
}

func TestHostname(t *testing.T) {
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatalf("failed to configure exe path: %v", err)
	}

	stop := testutil.StartReaper()
	defer stop()

	tests := []struct {
		name       string
		bwrapArgs  []string
		wantOutput string
	}{
		{
			name: "Hostname",
			bwrapArgs: []string{
				"--hostname", "test-host",
				"--ro-bind", "/", "/",
				"--",
				"/bin/hostname",
			},
			wantOutput: "test-host",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runRootDir := newRunRootDir(t)

			args := append([]string{
				"--root", runRootDir,
				"bwrap",
			}, tc.bwrapArgs...)

			cmd := exec.Command(specutils.ExePath, args...)

			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := testutil.RunCmd(cmd); err != nil {
				t.Fatalf("runsc bwrap failed: %v\nStderr: %s", err, stderr.String())
			}

			output := strings.TrimSpace(stdout.String())
			if tc.wantOutput != "" && !strings.Contains(output, tc.wantOutput) {
				t.Errorf("output = %q, want it to contain %q", output, tc.wantOutput)
			}
		})
	}
}

func TestProc(t *testing.T) {
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatalf("failed to configure exe path: %v", err)
	}

	stop := testutil.StartReaper()
	defer stop()

	tests := []struct {
		name       string
		bwrapArgs  []string
		wantOutput string
	}{
		{
			name: "Proc",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--proc", "/proc1",
				"--",
				"/bin/ls", "/proc1",
			},
			wantOutput: "cpuinfo",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runRootDir := newRunRootDir(t)

			args := append([]string{
				"--root", runRootDir,
				"bwrap",
			}, tc.bwrapArgs...)

			cmd := exec.Command(specutils.ExePath, args...)

			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := testutil.RunCmd(cmd); err != nil {
				t.Fatalf("runsc bwrap failed: %v\nStderr: %s", err, stderr.String())
			}

			output := strings.TrimSpace(stdout.String())
			if tc.wantOutput != "" && !strings.Contains(output, tc.wantOutput) {
				t.Errorf("output = %q, want it to contain %q", output, tc.wantOutput)
			}
		})
	}
}

func TestCapabilities(t *testing.T) {
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatalf("failed to configure exe path: %v", err)
	}

	stop := testutil.StartReaper()
	defer stop()

	tests := []struct {
		name       string
		bwrapArgs  []string
		wantOutput string
	}{
		{
			name: "CapDropAll",
			bwrapArgs: []string{
				"--unshare-all",
				"--ro-bind", "/", "/",
				"--cap-drop", "ALL",
				"--",
				"/bin/cat", "/proc/self/status",
			},
			// All bits zeroed out after dropping ALL capabilities.
			wantOutput: "CapEff:\t0000000000000000",
		},
		{
			name: "CapDropAllAndAddNetAdmin",
			bwrapArgs: []string{
				"--unshare-all",
				"--ro-bind", "/", "/",
				"--cap-drop", "ALL",
				"--cap-add", "NET_ADMIN",
				"--",
				"/bin/cat", "/proc/self/status",
			},
			// CAP_NET_ADMIN is bit 12 (1 << 12 = 0x1000).
			wantOutput: "CapEff:\t0000000000001000",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runRootDir := newRunRootDir(t)

			args := append([]string{
				"--root", runRootDir,
				"bwrap",
			}, tc.bwrapArgs...)

			cmd := exec.Command(specutils.ExePath, args...)

			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := testutil.RunCmd(cmd); err != nil {
				t.Fatalf("runsc bwrap failed: %v\nStderr: %s", err, stderr.String())
			}

			output := strings.TrimSpace(stdout.String())
			if tc.wantOutput != "" && !strings.Contains(output, tc.wantOutput) {
				t.Errorf("output missing expected capability mask:\ngot:\n%s\nwant to contain: %q", output, tc.wantOutput)
			}
		})
	}
}

func TestArgv0(t *testing.T) {
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatalf("failed to configure exe path: %v", err)
	}

	stop := testutil.StartReaper()
	defer stop()

	tests := []struct {
		name       string
		bwrapArgs  []string
		wantOutput string
	}{
		{
			name: "CustomArgv0",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--argv0", "my-custom-sh",
				"--",
				"/bin/sh", "-c", "echo $0",
			},
			wantOutput: "my-custom-sh",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runRootDir := newRunRootDir(t)

			args := append([]string{
				"--root", runRootDir,
				"bwrap",
			}, tc.bwrapArgs...)

			cmd := exec.Command(specutils.ExePath, args...)

			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := testutil.RunCmd(cmd); err != nil {
				t.Fatalf("runsc bwrap failed: %v\nStderr: %s", err, stderr.String())
			}

			output := strings.TrimSpace(stdout.String())
			if tc.wantOutput != "" && !strings.Contains(output, tc.wantOutput) {
				t.Errorf("output = %q, want it to contain %q", output, tc.wantOutput)
			}
		})
	}
}

func TestPerms(t *testing.T) {
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatalf("failed to configure exe path: %v", err)
	}

	stop := testutil.StartReaper()
	defer stop()

	tests := []struct {
		name       string
		bwrapArgs  []string
		wantOutput string
	}{
		{
			name: "TmpfsPerms",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--perms", "0700", "--tmpfs", "/foo",
				"--",
				"/bin/sh", "-c", "stat -c %a /foo",
			},
			wantOutput: "700",
		},
		{
			// Without --perms the tmpfs keeps gVisor's default mode, which is
			// 0777 plus the sticky bit.
			name: "TmpfsDefaultPerms",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--tmpfs", "/foo",
				"--",
				"/bin/sh", "-c", "stat -c %a /foo",
			},
			wantOutput: "1777",
		},
		{
			// --perms is consumed by the mount that follows it, so /b falls back
			// to the tmpfs default instead of inheriting the 0700.
			name: "PermsDoNotApplyToNextTmpfs",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--perms", "0700", "--tmpfs", "/a",
				"--tmpfs", "/b",
				"--",
				"/bin/sh", "-c", "echo $(stat -c %a /a) $(stat -c %a /b)",
			},
			wantOutput: "700 1777",
		},
		{
			name: "PermsApplyIndependentlyPerTmpfs",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--perms", "0700", "--tmpfs", "/a",
				"--perms", "0500", "--tmpfs", "/b",
				"--",
				"/bin/sh", "-c", "echo $(stat -c %a /a) $(stat -c %a /b)",
			},
			wantOutput: "700 500",
		},
		{
			// --perms only ever affects what follows it, so the mount declared
			// before it keeps the default mode.
			name: "PermsDoNotApplyToEarlierTmpfs",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--tmpfs", "/a",
				"--perms", "0700", "--tmpfs", "/b",
				"--",
				"/bin/sh", "-c", "echo $(stat -c %a /a) $(stat -c %a /b)",
			},
			wantOutput: "1777 700",
		},
		// The --dir cases below sit under a tmpfs, where --dir is itself a tmpfs
		// mount and --perms sets its mode.
		{
			name: "DirPerms",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--tmpfs", "/mnt",
				"--perms", "0700", "--dir", "/mnt/foo",
				"--",
				"/bin/sh", "-c", "stat -c %a /mnt/foo",
			},
			wantOutput: "700",
		},
		{
			// Without --perms the directory keeps gVisor's tmpfs default mode,
			// which is 0777 plus the sticky bit.
			name: "DirDefaultPerms",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--tmpfs", "/mnt",
				"--dir", "/mnt/foo",
				"--",
				"/bin/sh", "-c", "stat -c %a /mnt/foo",
			},
			wantOutput: "1777",
		},
		{
			// --perms is consumed by the directory that follows it, so /mnt/b
			// falls back to the tmpfs default instead of inheriting the 0700.
			name: "PermsDoNotApplyToNextDir",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--tmpfs", "/mnt",
				"--perms", "0700", "--dir", "/mnt/a",
				"--dir", "/mnt/b",
				"--",
				"/bin/sh", "-c", "echo $(stat -c %a /mnt/a) $(stat -c %a /mnt/b)",
			},
			wantOutput: "700 1777",
		},
		{
			name: "PermsApplyIndependentlyPerDir",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--tmpfs", "/mnt",
				"--perms", "0700", "--dir", "/mnt/a",
				"--perms", "0500", "--dir", "/mnt/b",
				"--",
				"/bin/sh", "-c", "echo $(stat -c %a /mnt/a) $(stat -c %a /mnt/b)",
			},
			wantOutput: "700 500",
		},
		{
			// --perms only ever affects what follows it, so the directory
			// declared before it keeps the default mode.
			name: "PermsDoNotApplyToEarlierDir",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--tmpfs", "/mnt",
				"--dir", "/mnt/a",
				"--perms", "0700", "--dir", "/mnt/b",
				"--",
				"/bin/sh", "-c", "echo $(stat -c %a /mnt/a) $(stat -c %a /mnt/b)",
			},
			wantOutput: "1777 700",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runRootDir := newRunRootDir(t)

			args := append([]string{
				"--root", runRootDir,
				"bwrap",
			}, tc.bwrapArgs...)

			cmd := exec.Command(specutils.ExePath, args...)

			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := testutil.RunCmd(cmd); err != nil {
				t.Fatalf("runsc bwrap failed: %v\nStderr: %s", err, stderr.String())
			}

			output := strings.TrimSpace(stdout.String())
			if tc.wantOutput != "" && !strings.Contains(output, tc.wantOutput) {
				t.Errorf("output = %q, want it to contain %q", output, tc.wantOutput)
			}
		})
	}
}

func TestDir(t *testing.T) {
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatalf("failed to configure exe path: %v", err)
	}

	stop := testutil.StartReaper()
	defer stop()

	// hostDir is bind mounted at /mnt in the cases that need a writable host
	// directory. Each case gets a fresh one.
	const hostDir = "HOST_DIR"
	tests := []struct {
		name string
		// setup prepares hostDir before the run.
		setup func(t *testing.T, hostDir string)
		// bwrapArgs are the arguments, with hostDir standing in for the host
		// directory.
		bwrapArgs  []string
		wantOutput string
		// wantErr, if set, is text the failed run's stderr must contain.
		wantErr string
		// wantHostMode is the mode of hostDir/new afterwards, 0 if it must not
		// exist.
		wantHostMode os.FileMode
		// wantHostFile is a path under hostDir that must exist afterwards.
		wantHostFile string
	}{
		// Without a bind mount behind DEST, --dir is a tmpfs stand-in.
		{
			name: "CreatesParents",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--tmpfs", "/mnt",
				"--dir", "/mnt/a/b/c",
				"--",
				"/bin/sh", "-c", "test -d /mnt/a/b/c && echo ok",
			},
			wantOutput: "ok",
		},
		{
			name: "Writable",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--tmpfs", "/mnt",
				"--dir", "/mnt/foo",
				"--",
				"/bin/sh", "-c", "touch /mnt/foo/file && echo ok",
			},
			wantOutput: "ok",
		},
		// Under a bind mount, --dir works on the host as bubblewrap's mkdir
		// does through the bind.
		{
			name: "MissingInWritableBind",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--bind", hostDir, "/mnt",
				"--dir", "/mnt/new",
				"--",
				"/bin/sh", "-c", "echo data > /mnt/new/file && echo ok",
			},
			wantOutput:   "ok",
			wantHostMode: 0755,
			wantHostFile: "new/file",
		},
		{
			name: "MissingInWritableBindWithPerms",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--bind", hostDir, "/mnt",
				"--perms", "0700", "--dir", "/mnt/new",
				"--",
				"/bin/sh", "-c", "stat -c %a /mnt/new",
			},
			wantOutput:   "700",
			wantHostMode: 0700,
		},
		{
			name: "MissingParentsInWritableBind",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--bind", hostDir, "/mnt",
				"--dir", "/mnt/new/a/b",
				"--",
				"/bin/sh", "-c", "touch /mnt/new/a/b/file && echo ok",
			},
			wantOutput:   "ok",
			wantHostMode: 0755,
			wantHostFile: "new/a/b/file",
		},
		{
			// An existing directory keeps its mode and contents rather than
			// being hidden behind an empty mount. 0751 differs from the 0755
			// a new directory would get, and still lets a sandbox user that
			// does not own it, as under sudo, reach the marker.
			name: "ExistingInWritableBind",
			setup: func(t *testing.T, hostDir string) {
				newDir := filepath.Join(hostDir, "new")
				if err := os.Mkdir(newDir, 0751); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(newDir, 0751); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(newDir, "marker"), nil, 0644); err != nil {
					t.Fatal(err)
				}
			},
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--bind", hostDir, "/mnt",
				"--dir", "/mnt/new",
				"--",
				"/bin/sh", "-c", "test -f /mnt/new/marker && echo ok",
			},
			wantOutput:   "ok",
			wantHostMode: 0751,
			wantHostFile: "new/marker",
		},
		{
			name: "ExistingInReadOnlyBind",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--dir", "/usr",
				"--",
				"/bin/sh", "-c", "test -d /usr/bin && echo ok",
			},
			wantOutput: "ok",
		},
		{
			// bubblewrap's mkdir fails with EROFS inside a read-only bind, and
			// so does runsc, without touching the host.
			name: "MissingInReadOnlyBind",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", hostDir, "/mnt",
				"--dir", "/mnt/new",
				"--",
				"/bin/sh", "-c", "echo unreachable",
			},
			wantErr: "Can't mkdir /mnt/new: read-only file system",
		},
		// A directory that an earlier mount provides already exists, so --dir
		// leaves the mount alone rather than hiding it.
		{
			name: "ExistingTmpfs",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--perms", "0700", "--tmpfs", "/mnt",
				"--dir", "/mnt",
				"--",
				"/bin/sh", "-c", "stat -c %a /mnt",
			},
			wantOutput: "700",
		},
		{
			name: "ExistingProc",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--proc", "/proc",
				"--dir", "/proc",
				"--",
				"/bin/sh", "-c", "test -e /proc/self/status && echo ok",
			},
			wantOutput: "ok",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runRootDir := newRunRootDir(t)
			// Under sudo, the sandbox user that SUDO_UID maps to must be able
			// to enter the directory, whatever the umask of the test.
			dir := t.TempDir()
			if err := os.Chmod(dir, 0755); err != nil {
				t.Fatal(err)
			}
			if tc.setup != nil {
				tc.setup(t, dir)
			}

			args := []string{"--root", runRootDir, "bwrap"}
			for _, arg := range tc.bwrapArgs {
				if arg == hostDir {
					arg = dir
				}
				args = append(args, arg)
			}
			cmd := exec.Command(specutils.ExePath, args...)

			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			// bubblewrap clears its umask while it sets up the sandbox, so a
			// restrictive one inherited by runsc must not change the host modes
			// below. Only runsc gets it: under sudo, a 0700 dir from t.TempDir()
			// would shut out the sandbox user that SUDO_UID maps to.
			oldMask := unix.Umask(077)
			err := testutil.RunCmd(cmd)
			unix.Umask(oldMask)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("runsc bwrap succeeded, want failure with %q\nStdout: %s", tc.wantErr, stdout.String())
				}
				if !strings.Contains(stderr.String(), tc.wantErr) {
					t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tc.wantErr)
				}
			} else if err != nil {
				t.Fatalf("runsc bwrap failed: %v\nStderr: %s", err, stderr.String())
			}

			output := strings.TrimSpace(stdout.String())
			if tc.wantOutput != "" && !strings.Contains(output, tc.wantOutput) {
				t.Errorf("output = %q, want it to contain %q", output, tc.wantOutput)
			}

			newDir := filepath.Join(dir, "new")
			info, err := os.Stat(newDir)
			if tc.wantHostMode == 0 {
				if !errors.Is(err, os.ErrNotExist) {
					t.Errorf("os.Stat(%q) = %v, want %v", newDir, err, os.ErrNotExist)
				}
			} else if err != nil {
				t.Errorf("os.Stat(%q) = %v, want a directory", newDir, err)
			} else if !info.IsDir() || info.Mode().Perm() != tc.wantHostMode {
				t.Errorf("%q is %v, want a directory with mode %v", newDir, info.Mode(), tc.wantHostMode)
			}
			if tc.wantHostFile != "" {
				if _, err := os.Stat(filepath.Join(dir, tc.wantHostFile)); err != nil {
					t.Errorf("host file missing after the run: %v", err)
				}
			}
		})
	}
}

func TestAsPID1(t *testing.T) {
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatalf("failed to configure exe path: %v", err)
	}

	stop := testutil.StartReaper()
	defer stop()

	tests := []struct {
		name      string
		bwrapArgs []string
		wantPID1  bool
	}{
		{
			name: "AsPID1",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--as-pid-1",
				"--",
				"/bin/sh", "-c", "echo $$",
			},
			wantPID1: true,
		},
		{
			// Without --as-pid-1 the /bin/sleep placeholder is PID 1.
			name: "NotPID1ByDefault",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--",
				"/bin/sh", "-c", "echo $$",
			},
			wantPID1: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runRootDir := newRunRootDir(t)

			args := append([]string{
				"--root", runRootDir,
				"bwrap",
			}, tc.bwrapArgs...)

			cmd := exec.Command(specutils.ExePath, args...)

			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := testutil.RunCmd(cmd); err != nil {
				t.Fatalf("runsc bwrap failed: %v\nStderr: %s", err, stderr.String())
			}

			pid := strings.TrimSpace(stdout.String())
			if gotPID1 := pid == "1"; gotPID1 != tc.wantPID1 {
				t.Errorf("COMMAND ran as PID %q, want PID 1: %t", pid, tc.wantPID1)
			}
		})
	}
}

// TestAsPID1ExitStatus checks that runsc bwrap exits with COMMAND's exit status
// when COMMAND runs as PID 1.
func TestAsPID1ExitStatus(t *testing.T) {
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatalf("failed to configure exe path: %v", err)
	}

	stop := testutil.StartReaper()
	defer stop()

	cmd := exec.Command(specutils.ExePath, "--root", newRunRootDir(t), "bwrap",
		"--unshare-user",
		"--ro-bind", "/", "/",
		"--as-pid-1",
		"--",
		"/bin/sh", "-c", "exit 7",
	)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := testutil.RunCmd(cmd)
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 7 {
		t.Errorf("runsc bwrap = %v, want exit status 7\nStderr: %s", err, stderr.String())
	}
}

// TestAsPID1Argv0 checks --as-pid-1 and --argv0 alone and together. --as-pid-1
// decides whether COMMAND is PID 1, and --argv0 decides its argv[0]. Neither
// flag changes what the other does.
func TestAsPID1Argv0(t *testing.T) {
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatalf("failed to configure exe path: %v", err)
	}

	stop := testutil.StartReaper()
	defer stop()

	tests := []struct {
		name      string
		bwrapArgs []string
		wantArgv0 string
		wantPID1  bool
	}{
		{
			name: "Default",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--",
				"/bin/sh", "-c", "echo $0 $$",
			},
			wantArgv0: "/bin/sh",
			wantPID1:  false,
		},
		{
			name: "Argv0",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--argv0", "custom-sh",
				"--",
				"/bin/sh", "-c", "echo $0 $$",
			},
			wantArgv0: "custom-sh",
			wantPID1:  false,
		},
		{
			name: "AsPID1",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--as-pid-1",
				"--",
				"/bin/sh", "-c", "echo $0 $$",
			},
			wantArgv0: "/bin/sh",
			wantPID1:  true,
		},
		{
			name: "AsPID1AndArgv0",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--as-pid-1",
				"--argv0", "custom-sh",
				"--",
				"/bin/sh", "-c", "echo $0 $$",
			},
			wantArgv0: "custom-sh",
			wantPID1:  true,
		},
		{
			// COMMAND has no slash, so the Sentry looks it up in PATH by its
			// name, sh, not by argv[0].
			name: "AsPID1AndArgv0PathLookup",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--as-pid-1",
				"--argv0", "custom-sh",
				"--",
				"sh", "-c", "echo $0 $$",
			},
			wantArgv0: "custom-sh",
			wantPID1:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runRootDir := newRunRootDir(t)

			args := append([]string{
				"--root", runRootDir,
				"bwrap",
			}, tc.bwrapArgs...)

			cmd := exec.Command(specutils.ExePath, args...)

			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := testutil.RunCmd(cmd); err != nil {
				t.Fatalf("runsc bwrap failed: %v\nStderr: %s", err, stderr.String())
			}

			argv0, pid, ok := strings.Cut(strings.TrimSpace(stdout.String()), " ")
			if !ok {
				t.Fatalf(`output = %q, want "<argv0> <pid>"`, stdout.String())
			}
			if argv0 != tc.wantArgv0 {
				t.Errorf("COMMAND ran with argv[0] %q, want %q", argv0, tc.wantArgv0)
			}
			if gotPID1 := pid == "1"; gotPID1 != tc.wantPID1 {
				t.Errorf("COMMAND ran as PID %q, want PID 1: %t", pid, tc.wantPID1)
			}
		})
	}
}

func TestDev(t *testing.T) {
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatalf("failed to configure exe path: %v", err)
	}

	stop := testutil.StartReaper()
	defer stop()

	// check succeeds if DIR holds working device nodes, the standard symlinks
	// and a devpts at DIR/pts.
	check := func(dir string) string {
		return fmt.Sprintf("test -c %[1]s/null && echo x > %[1]s/null && "+
			"test -c %[1]s/urandom && test -L %[1]s/stdin && "+
			"test -c %[1]s/pts/ptmx && echo ok", dir)
	}

	tests := []struct {
		name      string
		bwrapArgs []string
	}{
		{
			name: "NewDest",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--tmpfs", "/mnt",
				"--dev", "/mnt/dev",
				"--",
				"/bin/sh", "-c", check("/mnt/dev"),
			},
		},
		{
			name: "ReplaceDev",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--dev", "/dev",
				"--",
				"/bin/sh", "-c", check("/dev"),
			},
		},
		{
			// runsc always serves /dev from its dev filesystem, so a tmpfs
			// at /dev still holds the device nodes.
			name: "TmpfsAtDev",
			bwrapArgs: []string{
				"--unshare-user",
				"--ro-bind", "/", "/",
				"--tmpfs", "/dev",
				"--",
				"/bin/sh", "-c", check("/dev"),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runRootDir := newRunRootDir(t)

			args := append([]string{
				"--root", runRootDir,
				"bwrap",
			}, tc.bwrapArgs...)

			cmd := exec.Command(specutils.ExePath, args...)

			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := testutil.RunCmd(cmd); err != nil {
				t.Fatalf("runsc bwrap failed: %v\nStderr: %s", err, stderr.String())
			}

			if got := strings.TrimSpace(stdout.String()); got != "ok" {
				t.Errorf("output = %q, want %q", got, "ok")
			}
		})
	}
}

// TestArgsAfterSubcommand checks that the bwrap arguments start after the
// subcommand name, also when an earlier argument is "bwrap".
func TestArgsAfterSubcommand(t *testing.T) {
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatalf("failed to configure exe path: %v", err)
	}

	stop := testutil.StartReaper()
	defer stop()

	bwrapArgs := []string{"--ro-bind", "/", "/", "--", "/bin/echo", "ok"}
	tests := []struct {
		name string
		cmd  func(t *testing.T) *exec.Cmd
	}{
		{
			// Tools find bwrap through PATH, so argv[0] is the bare name.
			// runsc then gets no global flags, so XDG_RUNTIME_DIR sets the
			// runtime root directory.
			name: "Alias",
			cmd: func(t *testing.T) *exec.Cmd {
				link := filepath.Join(t.TempDir(), "bwrap")
				if err := os.Symlink(specutils.ExePath, link); err != nil {
					t.Fatalf("failed to create symlink: %v", err)
				}
				xdgDir := t.TempDir()
				t.Cleanup(func() { specutils.UnmountNullNetNS(filepath.Join(xdgDir, "runsc")) })
				cmd := exec.Command(link, bwrapArgs...)
				cmd.Args[0] = "bwrap"
				cmd.Env = append(os.Environ(), "XDG_RUNTIME_DIR="+xdgDir)
				return cmd
			},
		},
		{
			name: "GlobalFlagValue",
			cmd: func(t *testing.T) *exec.Cmd {
				args := append([]string{"--root", newRunRootDir(t), "--debug-command", "bwrap", "bwrap"}, bwrapArgs...)
				return exec.Command(specutils.ExePath, args...)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := tc.cmd(t)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := testutil.RunCmd(cmd); err != nil {
				t.Fatalf("bwrap failed: %v\nStderr: %s", err, stderr.String())
			}
			if got, want := stdout.String(), "ok\n"; got != want {
				t.Errorf("stdout = %q, want %q", got, want)
			}
		})
	}
}

// runscVersion returns the version that `runsc --version` prints.
func runscVersion(t *testing.T) string {
	t.Helper()
	var stdout bytes.Buffer
	cmd := exec.Command(specutils.ExePath, "--version")
	cmd.Stdout = &stdout
	if err := testutil.RunCmd(cmd); err != nil {
		t.Fatalf("runsc --version failed: %v", err)
	}
	out := stdout.String()
	v, ok := strings.CutPrefix(strings.SplitN(out, "\n", 2)[0], "runsc version ")
	if !ok {
		t.Fatalf("runsc --version printed %q", out)
	}
	return v
}

// checkVersion runs cmd and checks that it prints only wantVersion.
func checkVersion(t *testing.T, cmd *exec.Cmd, wantVersion string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := testutil.RunCmd(cmd); err != nil {
		t.Fatalf("runsc bwrap failed: %v\nStderr: %s", err, stderr.String())
	}
	if got := stdout.String(); got != wantVersion {
		t.Errorf("stdout = %q, want %q", got, wantVersion)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want it empty", stderr.String())
	}
}

// TestVersion checks that --version prints the bubblewrap version and exits
// without running a command or creating a sandbox.
func TestVersion(t *testing.T) {
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatalf("failed to configure exe path: %v", err)
	}

	stop := testutil.StartReaper()
	defer stop()

	wantVersion := "bubblewrap 0.11.0 (runsc " + runscVersion(t) + ")\n"

	// hostDir stands in for a fresh host directory.
	const hostDir = "HOST_DIR"
	tests := []struct {
		name      string
		bwrapArgs []string
	}{
		{
			name:      "Version",
			bwrapArgs: []string{"--version"},
		},
		{
			name:      "AfterPerms",
			bwrapArgs: []string{"--perms", "0700", "--version"},
		},
		{
			name:      "BeforeCommand",
			bwrapArgs: []string{"--setenv", "FOO", "bar", "--version", "--", "/bin/false"},
		},
		{
			// The --dir is not created on the host.
			name:      "AfterDir",
			bwrapArgs: []string{"--bind", hostDir, "/mnt", "--dir", "/mnt/new", "--version"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runRootDir := newRunRootDir(t)
			dir := t.TempDir()

			args := []string{"--root", runRootDir, "bwrap"}
			for _, arg := range tc.bwrapArgs {
				if arg == hostDir {
					arg = dir
				}
				args = append(args, arg)
			}
			checkVersion(t, exec.Command(specutils.ExePath, args...), wantVersion)

			for _, d := range []string{runRootDir, dir} {
				if entries, err := os.ReadDir(d); err != nil || len(entries) != 0 {
					t.Errorf("%s has %v (err: %v), want it empty", d, entries, err)
				}
			}
		})
	}

	// Tools probe the version as an unprivileged user.
	t.Run("Unprivileged", func(t *testing.T) {
		uid, err := strconv.ParseUint(os.Getenv("SUDO_UID"), 10, 32)
		if err != nil {
			t.Skipf("SUDO_UID is not set: %v", err)
		}
		gid, err := strconv.ParseUint(os.Getenv("SUDO_GID"), 10, 32)
		if err != nil {
			t.Skipf("SUDO_GID is not set: %v", err)
		}
		cmd := exec.Command(specutils.ExePath, "bwrap", "--version")
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
		checkVersion(t, cmd, wantVersion)
	})

	// Tools find bwrap through PATH, so argv[0] is the bare name.
	t.Run("Alias", func(t *testing.T) {
		link := filepath.Join(t.TempDir(), "bwrap")
		if err := os.Symlink(specutils.ExePath, link); err != nil {
			t.Fatalf("failed to create symlink: %v", err)
		}
		cmd := exec.Command(link, "--version")
		cmd.Args[0] = "bwrap"
		checkVersion(t, cmd, wantVersion)
	})

	// runsc's own flag parser takes --version as a flag here, but to bwrap it
	// is the value of FOO, so the command runs. --setenv comes first because
	// runsc's parser stops at the first argument that is not an option, the
	// second "/" of --ro-bind.
	t.Run("AsSetenvValue", func(t *testing.T) {
		cmd := exec.Command(specutils.ExePath, "--root", newRunRootDir(t), "bwrap",
			"--setenv", "FOO", "--version", "--ro-bind", "/", "/", "/bin/sh", "-c", "echo $FOO")
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := testutil.RunCmd(cmd); err != nil {
			t.Fatalf("runsc bwrap failed: %v\nStderr: %s", err, stderr.String())
		}
		if got, want := stdout.String(), "--version\n"; got != want {
			t.Errorf("stdout = %q, want %q", got, want)
		}
	})
}
