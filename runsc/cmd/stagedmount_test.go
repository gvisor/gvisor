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

package cmd

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moby/sys/capability"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/control/controlapi"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/test/sandboxposture"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/cmd/sandboxsetup"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/container"
	"gvisor.dev/gvisor/runsc/sandbox"
)

// stagedMountConfig returns a configuration that runs the gofer in its own
// root, so that it stages mounts whose destination is missing.
func stagedMountConfig(t *testing.T, directfs bool, overlay string) *config.Config {
	t.Helper()
	needsRoot(t)
	if sync.RaceEnabled {
		t.Skip("Skipping test when running with race detector (gotsan); dynamically linked binary cannot re-exec in minimal chroot")
	}
	if !directfs {
		// The Sentry runs as nobody without directfs.
		mapped, err := sandboxposture.UserNamespaceMapsID(65534)
		if err != nil {
			t.Fatalf("Checking whether UID 65534 is mapped: %v", err)
		}
		if !mapped {
			skipUnlessRequired(t, "UID 65534 is not mapped in this user namespace")
		}
	}
	conf := testutil.TestConfig(t)
	conf.TestOnlyAllowRunAsCurrentUserWithoutChroot = false
	conf.IgnoreCgroups = true
	conf.DirectFS = directfs
	if err := conf.Overlay2.Set(overlay); err != nil {
		t.Fatal(err)
	}
	return conf
}

// missingDir is a directory that newStagedSpec does not create. It is as short
// as possible.
const missingDir = "/a"

// newStagedSpec returns the specification of a container that runs args in
// a root that belongs to the test. The root holds the host's programs and
// libraries, and the files in tree.
//
// newStagedSpec checks at the end of the test that the root holds wantNew and
// what it held before.
func newStagedSpec(t *testing.T, tree, wantNew map[string]string, args ...string) *specs.Spec {
	t.Helper()
	root := t.TempDir()
	spec := testutil.NewSpecWithArgs(args...)
	spec.Root.Path = root
	spec.Mounts = nil
	for _, dir := range []string{"bin", "sbin", "lib", "lib64", "usr"} {
		fi, err := os.Lstat("/" + dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink("/" + dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(root, dir)); err != nil {
				t.Fatal(err)
			}
			continue
		}
		makeTree(t, root, map[string]string{dir + "/": ""})
		spec.Mounts = append(spec.Mounts, specs.Mount{
			Type:        "bind",
			Source:      "/" + dir,
			Destination: "/" + dir,
			Options:     []string{"rbind", "ro"},
		})
	}
	makeTree(t, root, map[string]string{"dev/": "", "proc/": "", "sys/": "", "tmp/": ""})
	makeTree(t, root, tree)
	// The umask does not apply to the directories that other users need.
	if err := os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	want := readTree(t, root)
	maps.Copy(want, wantNew)
	t.Cleanup(func() {
		if got := readTree(t, root); !maps.Equal(got, want) {
			t.Errorf("The container root holds %q, want %q", got, want)
		}
	})
	return spec
}

// destroyContainer destroys c, and reports an error as a test failure.
func destroyContainer(t *testing.T, c *container.Container) {
	t.Helper()
	if err := c.Destroy(); err != nil {
		t.Errorf("Error destroying container: %v", err)
	}
}

// startStagedContainer creates and starts a container for spec.
//
// The caller must not run a testutil.Reaper: if it reaps the sandbox process
// of a container that exits before Container.Wait connects to it, Wait cannot
// get the exit status.
func startStagedContainer(
	t *testing.T,
	conf *config.Config,
	spec *specs.Spec,
) *container.Container {
	t.Helper()
	_, bundleDir, cleanup, err := testutil.SetupContainer(spec, conf)
	if err != nil {
		t.Fatalf("Error setting up container: %v", err)
	}
	t.Cleanup(cleanup)
	c, err := container.New(conf, container.Args{
		ID:        testutil.RandomContainerID(),
		Spec:      spec,
		BundleDir: bundleDir,
	})
	if err != nil {
		t.Fatalf("Error creating container: %v", err)
	}
	t.Cleanup(func() { destroyContainer(t, c) })
	if err := c.Start(conf); err != nil {
		t.Fatalf("Error starting container: %v", err)
	}
	return c
}

// runStagedContainer runs spec to completion and checks that it exits with
// status 0.
func runStagedContainer(t *testing.T, conf *config.Config, spec *specs.Spec) {
	t.Helper()
	c := startStagedContainer(t, conf, spec)
	ws, err := c.Wait()
	if err != nil {
		t.Fatalf("Error waiting for container: %v", err)
	}
	if ws.ExitStatus() != 0 {
		t.Errorf("%v: exit status %d, want 0", spec.Process.Args, ws.ExitStatus())
	}
}

// TestStagedMount checks that a directory mount whose destination does not
// exist in the container root works, and that only a writable root gets a mount
// point on the host.
func TestStagedMount(t *testing.T) {
	for _, tc := range []struct {
		name     string
		directfs bool
		readonly bool
		overlay  string
		// wantNew holds the mount points that the Sentry creates on the host.
		wantNew map[string]string
	}{
		{name: "readonly_directfs", directfs: true, readonly: true, overlay: "none"},
		{name: "readonly_lisafs", directfs: false, readonly: true, overlay: "none"},
		{name: "overlay_directfs", directfs: true, overlay: "root:memory"},
		{name: "overlay_lisafs", directfs: false, overlay: "root:memory"},
		{name: "writable_directfs", directfs: true, overlay: "none", wantNew: map[string]string{"a/": "", "a/a/": "", "a/a/b/": ""}},
		{name: "writable_lisafs", directfs: false, overlay: "none", wantNew: map[string]string{"a/": "", "a/a/": "", "a/a/b/": ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := stagedMountConfig(t, tc.directfs, tc.overlay)
			src := t.TempDir()
			if err := os.WriteFile(filepath.Join(src, "marker"), nil, 0644); err != nil {
				t.Fatal(err)
			}
			// Several levels of the destination are missing.
			dst := filepath.Join(missingDir, "a", "b")
			spec := newStagedSpec(t, nil, tc.wantNew, "/bin/sh", "-c", "test -e "+filepath.Join(dst, "marker"))
			spec.Root.Readonly = tc.readonly
			spec.Mounts = append(spec.Mounts, specs.Mount{
				Type:        "bind",
				Source:      src,
				Destination: dst,
				Options:     []string{"ro"},
			})
			runStagedContainer(t, conf, spec)
		})
	}
}

// TestStagedMountWritable checks that writes to a writable staged mount reach
// its source.
func TestStagedMountWritable(t *testing.T) {
	for _, directfs := range []bool{true, false} {
		t.Run(map[bool]string{true: "directfs", false: "lisafs"}[directfs], func(t *testing.T) {
			conf := stagedMountConfig(t, directfs, "none")
			src := t.TempDir()
			if err := os.Chmod(src, 0777); err != nil {
				t.Fatal(err)
			}
			dst := filepath.Join(missingDir, "rw")
			spec := newStagedSpec(t, nil, nil, "/bin/sh", "-c", "echo hello > "+filepath.Join(dst, "out"))
			spec.Mounts = append(spec.Mounts, specs.Mount{
				Type:        "bind",
				Source:      src,
				Destination: dst,
			})
			runStagedContainer(t, conf, spec)
			got, err := os.ReadFile(filepath.Join(src, "out"))
			if err != nil {
				t.Fatalf("Reading the file that the container wrote: %v", err)
			}
			if string(got) != "hello\n" {
				t.Errorf("The container wrote %q, want %q", got, "hello\n")
			}
		})
	}
}

// TestStagedMountGoferCapabilities checks that the gofer cannot change its root
// directory after setup.
func TestStagedMountGoferCapabilities(t *testing.T) {
	for _, directfs := range []bool{true, false} {
		t.Run(map[bool]string{true: "directfs", false: "lisafs"}[directfs], func(t *testing.T) {
			conf := stagedMountConfig(t, directfs, "none")
			spec := testutil.NewSpecWithArgs("/bin/sleep", "1000")
			// The Sentry mounts the root from the gofer, so the gofer has
			// completed its setup when the container is started.
			c := startStagedContainer(t, conf, spec)
			pid := c.GoferPid.Load()
			caps, err := capability.NewPid2(pid)
			if err != nil {
				t.Fatalf("capability.NewPid2(%d): %v", pid, err)
			}
			if err := caps.Load(); err != nil {
				t.Fatalf("Loading the capabilities of gofer %d: %v", pid, err)
			}
			for _, set := range sandboxsetup.AllCapTypes {
				if caps.Get(set, capability.CAP_SYS_CHROOT) {
					t.Errorf("Gofer %d has CAP_SYS_CHROOT in its %v set", pid, set)
				}
			}
		})
	}
}

// linkTo is the prefix of the contents of a symlink in makeTree.
const linkTo = "-> "

// makeTree creates files in dir. The keys of files are paths in dir. A key that
// ends with '/' is a directory. Contents that start with linkTo make a symlink.
func makeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, contents := range files {
		p := filepath.Join(dir, name)
		if strings.HasSuffix(name, "/") {
			if err := os.MkdirAll(p, 0755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if target, ok := strings.CutPrefix(contents, linkTo); ok {
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(p, []byte(contents), 0666); err != nil {
			t.Fatal(err)
		}
	}
}

// readTree returns the contents of dir in the format of makeTree. It includes
// all the directories.
func readTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := make(map[string]string)
	if err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return err
		}
		name, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			files[name+"/"] = ""
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			target, err := os.Readlink(p)
			files[name] = linkTo + target
			return err
		}
		contents, err := os.ReadFile(p)
		files[name] = string(contents)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return files
}

// TestStagedMountNested checks mounts whose destinations are in a staged mount.
func TestStagedMountNested(t *testing.T) {
	type child struct {
		// dst is the destination in the staged mount.
		dst string
		// The source is inOuter, a path in the source of the staged mount,
		// if set, or a file with these contents, if set, or a directory that
		// holds files.
		inOuter  string
		contents string
		files    map[string]string
	}
	for _, tc := range []struct {
		name     string
		readonly bool
		// outer is the source of the staged mount.
		outer map[string]string
		// children are the mounts in the staged mount. They are read-only.
		children []child
		// script runs in the staged mount.
		script string
		// want is the source of the staged mount after the container exits.
		want map[string]string
	}{
		{
			name:     "missing_dir",
			readonly: true,
			children: []child{{dst: "inner", files: map[string]string{"marker": ""}}},
			script:   "test -e inner/marker",
			want:     map[string]string{},
		},
		{
			// The host enforces the flags of the child, also for an
			// application that unmounts it.
			name:     "readonly_child",
			outer:    map[string]string{".git/config": "host"},
			children: []child{{dst: ".git", inOuter: ".git"}},
			script:   "echo hello > out && umount .git && test -e .git/config && ! echo x > .git/config && ! echo x > .git/new",
			want:     map[string]string{".git/": "", ".git/config": "host", "out": "hello\n"},
		},
		{
			// The child hides the file on the host, also for an application
			// that unmounts it.
			name:     "hidden_file",
			outer:    map[string]string{"secret": "outer"},
			children: []child{{dst: "secret", contents: "child"}},
			script:   `test "$(cat secret)" = child && umount secret && test "$(cat secret)" = child`,
			want:     map[string]string{"secret": "outer"},
		},
		{
			name:     "file",
			readonly: true,
			outer:    map[string]string{"f": "outer"},
			children: []child{{dst: "f", contents: "child"}},
			script:   `test "$(cat f)" = child`,
			want:     map[string]string{"f": "outer"},
		},
		{
			// The gofer creates mount points for files.
			name:     "missing_file",
			readonly: true,
			children: []child{{dst: "f", contents: "child"}},
			script:   `test "$(cat f)" = child`,
			want:     map[string]string{"f": ""},
		},
		{
			name:     "three_levels",
			readonly: true,
			outer:    map[string]string{"a/": ""},
			children: []child{
				{dst: "a", files: map[string]string{"marker": ""}},
				{dst: "a/b", files: map[string]string{"f": "b"}},
				{dst: "a/b/f", contents: "child"},
			},
			script: `test -e a/marker && test "$(cat a/b/f)" = child`,
			want:   map[string]string{"a/": ""},
		},
	} {
		for _, directfs := range []bool{true, false} {
			t.Run(tc.name+map[bool]string{true: "/directfs", false: "/lisafs"}[directfs], func(t *testing.T) {
				conf := stagedMountConfig(t, directfs, "none")
				outer := t.TempDir()
				if err := os.Chmod(outer, 0777); err != nil {
					t.Fatal(err)
				}
				makeTree(t, outer, tc.outer)
				dst := missingDir
				spec := newStagedSpec(t, nil, nil, "/bin/sh", "-c", "cd "+dst+" && "+tc.script)
				m := specs.Mount{Type: "bind", Source: outer, Destination: dst}
				if tc.readonly {
					m.Options = []string{"ro"}
				}
				spec.Mounts = append(spec.Mounts, m)
				for _, c := range tc.children {
					src := t.TempDir()
					switch {
					case c.inOuter != "":
						src = filepath.Join(outer, c.inOuter)
					case c.contents != "":
						makeTree(t, src, map[string]string{"file": c.contents})
						src = filepath.Join(src, "file")
					default:
						makeTree(t, src, c.files)
					}
					spec.Mounts = append(spec.Mounts, specs.Mount{
						Type:        "bind",
						Source:      src,
						Destination: filepath.Join(dst, c.dst),
						Options:     []string{"ro"},
					})
				}
				runStagedContainer(t, conf, spec)
				if got := readTree(t, outer); !maps.Equal(got, tc.want) {
					t.Errorf("The source of the staged mount holds %q, want %q", got, tc.want)
				}
			})
		}
	}
}

// TestStagedMountOrder checks that mounts whose destinations are missing look
// like the same mounts on existing mount points. In both cases, a mount hides
// the mounts before it that it covers.
func TestStagedMountOrder(t *testing.T) {
	type mount struct {
		dst string
		// The source is a file with these contents, if set, or a directory
		// that holds files.
		contents string
		files    map[string]string
	}
	for _, tc := range []struct {
		name string
		// root holds files in the container root in both cases.
		root map[string]string
		// mountPoints are the files that are only in the root with mount
		// points.
		mountPoints map[string]string
		mounts      []mount
		// want maps paths in the container to the contents of the files.
		want map[string]string
		// wantNew holds the mount points of files that the gofer creates.
		wantNew map[string]string
		// wantErr is a part of the error if the container does not start.
		wantErr string
	}{
		{
			name:        "child_parent",
			mountPoints: map[string]string{"p/c/": ""},
			mounts: []mount{
				{dst: "/p/c", files: map[string]string{"id": "0"}},
				{dst: "/p", files: map[string]string{"id": "1", "c/id": "1c"}},
			},
			want: map[string]string{"/p/id": "1", "/p/c/id": "1c"},
		},
		{
			// The gofer cannot serve a mount that has no path.
			name:        "child_parent_without_mount_point",
			mountPoints: map[string]string{"p/c/": ""},
			mounts: []mount{
				{dst: "/p/c", files: map[string]string{"id": "0"}},
				{dst: "/p", files: map[string]string{"id": "1"}},
			},
			// Only the log of the gofer has the reason.
			wantErr: "the sandbox exited before the container started",
		},
		{
			name:        "same_destination",
			mountPoints: map[string]string{"p/": ""},
			mounts: []mount{
				{dst: "/p", files: map[string]string{"id": "0"}},
				{dst: "/p", files: map[string]string{"id": "1"}},
			},
			want: map[string]string{"/p/id": "1"},
		},
		{
			name:        "three_levels_up",
			mountPoints: map[string]string{"p/c/g/": ""},
			mounts: []mount{
				{dst: "/p/c/g", files: map[string]string{"id": "0"}},
				{dst: "/p/c", files: map[string]string{"id": "1", "g/id": "1g"}},
				{dst: "/p", files: map[string]string{"id": "2", "c/id": "2c", "c/g/id": "2cg"}},
			},
			want: map[string]string{"/p/id": "2", "/p/c/id": "2c", "/p/c/g/id": "2cg"},
		},
		{
			name:        "three_levels_down",
			mountPoints: map[string]string{"p/": ""},
			mounts: []mount{
				{dst: "/p", files: map[string]string{"id": "0", "c/id": "0c"}},
				{dst: "/p/c", files: map[string]string{"id": "1"}},
				{dst: "/p/c/g", files: map[string]string{"id": "2"}},
			},
			want: map[string]string{"/p/id": "0", "/p/c/id": "1", "/p/c/g/id": "2"},
		},
		{
			name:        "parent_child_parent",
			mountPoints: map[string]string{"p/": ""},
			mounts: []mount{
				{dst: "/p", files: map[string]string{"id": "0"}},
				{dst: "/p/c", files: map[string]string{"id": "1"}},
				{dst: "/p", files: map[string]string{"id": "2", "c/id": "2c"}},
			},
			want: map[string]string{"/p/id": "2", "/p/c/id": "2c"},
		},
		{
			name:        "child_parent_child",
			mountPoints: map[string]string{"p/c/": ""},
			mounts: []mount{
				{dst: "/p/c", files: map[string]string{"id": "0"}},
				{dst: "/p", files: map[string]string{"id": "1", "c/id": "1c"}},
				{dst: "/p/c", files: map[string]string{"id": "2"}},
			},
			want: map[string]string{"/p/id": "1", "/p/c/id": "2"},
		},
		{
			name:        "existing_parent_covers_child",
			root:        map[string]string{"p/": ""},
			mountPoints: map[string]string{"p/c/": ""},
			mounts: []mount{
				{dst: "/p/c", files: map[string]string{"id": "0"}},
				{dst: "/p", files: map[string]string{"id": "1", "c/id": "1c"}},
			},
			want: map[string]string{"/p/id": "1", "/p/c/id": "1c"},
		},
		{
			name: "existing_parent_twice",
			root: map[string]string{"p/": ""},
			mounts: []mount{
				{dst: "/p", files: map[string]string{"id": "0"}},
				{dst: "/p/c", files: map[string]string{"id": "1"}},
				{dst: "/p", files: map[string]string{"id": "2", "c/id": "2c"}},
			},
			want: map[string]string{"/p/id": "2", "/p/c/id": "2c"},
		},
		{
			name:        "parent_covers_existing_child",
			root:        map[string]string{"p/c/": ""},
			mountPoints: map[string]string{"p/d/": ""},
			mounts: []mount{
				{dst: "/p/c", files: map[string]string{"id": "0"}},
				{dst: "/p/d", files: map[string]string{"id": "1"}},
				{dst: "/p", files: map[string]string{"id": "2", "c/id": "2c", "d/id": "2d"}},
			},
			want: map[string]string{"/p/id": "2", "/p/c/id": "2c", "/p/d/id": "2d"},
		},
		{
			// "/pc" is not in "/p".
			name:        "sibling_with_same_prefix",
			mountPoints: map[string]string{"p/": "", "pc/": ""},
			mounts: []mount{
				{dst: "/pc", files: map[string]string{"id": "0"}},
				{dst: "/p", files: map[string]string{"id": "1"}},
			},
			want: map[string]string{"/pc/id": "0", "/p/id": "1"},
		},
		{
			name:        "symlink_in_root",
			root:        map[string]string{"l": linkTo + "/p"},
			mountPoints: map[string]string{"p/c/": ""},
			mounts: []mount{
				{dst: "/l/c", files: map[string]string{"id": "0"}},
				{dst: "/p", files: map[string]string{"id": "1", "c/id": "1c"}},
				{dst: "/l/c/g", files: map[string]string{"id": "2"}},
			},
			want: map[string]string{"/p/id": "1", "/p/c/id": "1c", "/l/c/g/id": "2"},
		},
		{
			name:        "symlink_in_staged_mount",
			mountPoints: map[string]string{"p/": "", "q/": ""},
			mounts: []mount{
				{dst: "/p", files: map[string]string{"l": linkTo + "/p/d", "m": linkTo + "../q", "d/id": "0d"}},
				{dst: "/p/l", files: map[string]string{"id": "1"}},
				{dst: "/p/m", files: map[string]string{"id": "2"}},
			},
			want: map[string]string{"/p/d/id": "1", "/p/l/id": "1", "/q/id": "2"},
		},
		{
			// The second mount hides the symlink to the first one.
			name:        "covered_symlink",
			root:        map[string]string{"d/l": linkTo + "/q"},
			mountPoints: map[string]string{"q/x/": ""},
			mounts: []mount{
				{dst: "/d/l/x", files: map[string]string{"id": "0"}},
				{dst: "/d", files: map[string]string{"id": "1", "l/x/id": "1lx"}},
				{dst: "/q/x/y", files: map[string]string{"id": "2"}},
			},
			want: map[string]string{"/q/x/id": "0", "/d/id": "1", "/d/l/x/id": "1lx", "/q/x/y/id": "2"},
		},
		{
			name:        "covered_by_symlink",
			mountPoints: map[string]string{"p/c/": ""},
			mounts: []mount{
				{dst: "/p/c", files: map[string]string{"id": "0"}},
				{dst: "/p", files: map[string]string{"c": linkTo + "d", "d/id": "1d"}},
			},
			want: map[string]string{"/p/c/id": "1d", "/p/d/id": "1d"},
		},
		{
			// The gofer creates a mount point whose path is not valid UTF-8.
			name:        "invalid_utf8",
			root:        map[string]string{"l": linkTo + "/\xff"},
			mountPoints: map[string]string{"\xff/": "", "p/": ""},
			mounts: []mount{
				{dst: "/l", files: map[string]string{"id": "0"}},
				{dst: "/p", files: map[string]string{"id": "1"}},
			},
			want:    map[string]string{"/l/id": "0", "/p/id": "1"},
			wantNew: map[string]string{"\xff/": ""},
		},
		{
			name:        "invalid_utf8_existing",
			root:        map[string]string{"l": linkTo + "/\xff", "\xff/": ""},
			mountPoints: map[string]string{"p/": ""},
			mounts: []mount{
				{dst: "/p", files: map[string]string{"id": "0"}},
				{dst: "/l", files: map[string]string{"id": "1"}},
			},
			want: map[string]string{"/l/id": "1", "/p/id": "0"},
		},
		{
			name:        "file_in_covered_mount",
			mountPoints: map[string]string{"p/": ""},
			mounts: []mount{
				{dst: "/p", files: map[string]string{"f": "0f"}},
				{dst: "/p/f", contents: "1"},
				{dst: "/p", files: map[string]string{"f": "2f"}},
			},
			want: map[string]string{"/p/f": "2f"},
		},
		{
			name:        "file_in_staged_child",
			mountPoints: map[string]string{"p/c/": ""},
			mounts: []mount{
				{dst: "/p/c", files: map[string]string{"id": "0"}},
				{dst: "/p/c/f", contents: "1"},
			},
			want: map[string]string{"/p/c/id": "0", "/p/c/f": "1"},
		},
		{
			name:        "covered_file",
			mountPoints: map[string]string{"p/f": ""},
			mounts: []mount{
				{dst: "/p/f", contents: "0"},
				{dst: "/p", files: map[string]string{"f": "1f"}},
			},
			want:    map[string]string{"/p/f": "1f"},
			wantNew: map[string]string{"p/": "", "p/f": ""},
		},
	} {
		for _, existing := range []bool{true, false} {
			for _, directfs := range []bool{true, false} {
				t.Run(tc.name+map[bool]string{true: "/existing", false: "/missing"}[existing]+map[bool]string{true: "/directfs", false: "/lisafs"}[directfs], func(t *testing.T) {
					conf := stagedMountConfig(t, directfs, "none")
					tree := maps.Clone(tc.root)
					if tree == nil {
						tree = make(map[string]string)
					}
					if existing {
						maps.Copy(tree, tc.mountPoints)
					}
					var script strings.Builder
					for name, contents := range tc.want {
						fmt.Fprintf(&script, `[ "$(cat %[1]s)" = %[2]s ] || { echo "%[1]s: $(cat %[1]s), want %[2]s"; r=1; }; `, name, contents)
					}
					spec := newStagedSpec(t, tree, tc.wantNew, "/bin/sh", "-c", script.String()+"exit $r")
					for _, m := range tc.mounts {
						src := t.TempDir()
						if m.contents != "" {
							makeTree(t, src, map[string]string{"file": m.contents})
							src = filepath.Join(src, "file")
						} else {
							makeTree(t, src, m.files)
						}
						spec.Mounts = append(spec.Mounts, specs.Mount{Type: "bind", Source: src, Destination: m.dst})
					}
					if tc.wantErr == "" {
						runStagedContainer(t, conf, spec)
						return
					}
					_, bundleDir, cleanup, err := testutil.SetupContainer(spec, conf)
					if err != nil {
						t.Fatalf("Error setting up container: %v", err)
					}
					defer cleanup()
					c, err := container.New(conf, container.Args{
						ID:        testutil.RandomContainerID(),
						Spec:      spec,
						BundleDir: bundleDir,
					})
					if err == nil {
						defer destroyContainer(t, c)
						err = c.Start(conf)
					}
					if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
						t.Errorf("Starting the container = %v, want an error that contains %q", err, tc.wantErr)
					}
				})
			}
		}
	}
}

// TestStagedMountHostUDS checks that the application can create and connect to
// a host Unix domain socket with a path of the maximum length in a mount.
func TestStagedMountHostUDS(t *testing.T) {
	for _, tc := range []struct {
		name string
		dst  string
		// tree holds the files in the container root.
		tree map[string]string
		// stagedBefore is the number of staged mounts before the mount.
		stagedBefore int
		// goferPath is the path of the mount in the root of the gofer.
		goferPath string
	}{
		{name: "staged", dst: missingDir, goferPath: "/0"},
		// The path in the gofer is longer than the path in the container.
		{name: "staged_high_index", dst: missingDir, stagedBefore: 36, goferPath: "/10"},
		{name: "staged_at_sign", dst: "/@", goferPath: "/0"},
		{name: "unstaged", dst: "/b", tree: map[string]string{"b/": ""}, goferPath: "/root/b"},
		{name: "unstaged_at_sign", dst: "/@", tree: map[string]string{"@/": ""}, goferPath: "/root/@"},
	} {
		// setup returns the source of a writable mount, the name of a socket
		// in it, and the configuration and the specification of a container
		// that runs test_app with args on that socket.
		setup := func(t *testing.T, hostUDS config.HostUDS, args ...string) (string, string, *config.Config, *specs.Spec) {
			conf := stagedMountConfig(t, true, "none")
			conf.HostUDS = hostUDS
			app, err := testutil.FindFile("test/cmd/test_app/test_app")
			if err != nil {
				t.Fatalf("Error finding test_app: %v", err)
			}
			// Socket paths have a short length limit, so do not use
			// t.TempDir.
			src, err := os.MkdirTemp("/tmp", "staged-uds")
			if err != nil {
				t.Fatal(err)
			}
			// Cleanups run in reverse order, so this one runs after the
			// container is destroyed.
			t.Cleanup(func() {
				if err := os.RemoveAll(src); err != nil {
					t.Errorf("Removing the source of the mount: %v", err)
				}
			})
			if err := os.Chmod(src, 0777); err != nil {
				t.Fatal(err)
			}
			dst := tc.dst
			// The longest path that fits in a socket address with its
			// terminating NUL byte.
			const maxPathLen = 107
			name := strings.Repeat("s", maxPathLen-len(dst)-1)
			argv := append([]string{"/app", "uds", "--once", "--socket", filepath.Join(dst, name), "--file", filepath.Join(dst, "out")}, args...)
			tree := map[string]string{"app": ""}
			maps.Copy(tree, tc.tree)
			spec := newStagedSpec(t, tree, nil, argv...)
			spec.Mounts = append(spec.Mounts, specs.Mount{
				Type:        "bind",
				Source:      app,
				Destination: "/app",
				Options:     []string{"ro"},
			})
			pad := t.TempDir()
			for i := range tc.stagedBefore {
				spec.Mounts = append(spec.Mounts, specs.Mount{Type: "bind", Source: pad, Destination: fmt.Sprintf("/pad%d", i)})
			}
			spec.Mounts = append(spec.Mounts, specs.Mount{
				Type:        "bind",
				Source:      src,
				Destination: dst,
			})
			return src, name, conf, spec
		}

		t.Run(tc.name+"/create", func(t *testing.T) {
			src, name, conf, spec := setup(t, config.HostUDSCreate, "--server-only")
			c := startStagedContainer(t, conf, spec)
			// The gofer runs until the application exits, and the application
			// waits for a connection.
			srcFI, err := os.Stat(src)
			if err != nil {
				t.Fatal(err)
			}
			goferPath := fmt.Sprintf("/proc/%d/root%s", c.GoferPid.Load(), tc.goferPath)
			if fi, err := os.Stat(goferPath); err != nil {
				t.Errorf("Finding the mount in the gofer: %v", err)
			} else if !os.SameFile(fi, srcFI) {
				t.Errorf("%s in the gofer is not the source of the mount", tc.goferPath)
			}
			exited := make(chan error, 1)
			go func() {
				ws, err := c.Wait()
				if err == nil && ws.ExitStatus() != 0 {
					err = fmt.Errorf("exit status %d", ws.ExitStatus())
				}
				exited <- err
			}()

			// The path of the socket on the host can be too long for a
			// socket address, so connect to it from its directory.
			t.Chdir(src)
			var conn net.Conn
			for conn == nil {
				var err error
				conn, err = net.Dial("unix", name)
				if err == nil {
					break
				}
				// The application did not bind the socket yet, or does
				// not listen on it yet.
				if !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ECONNREFUSED) {
					t.Fatalf("Connecting to %q: %v", name, err)
				}
				select {
				case err := <-exited:
					t.Fatalf("The container exited before it accepted a connection: %v", err)
				case <-time.After(10 * time.Millisecond):
				}
			}
			if _, err := conn.Write([]byte("42")); err != nil {
				t.Fatalf("Writing to %q: %v", name, err)
			}
			if err := conn.Close(); err != nil {
				t.Fatalf("Closing the connection to %q: %v", name, err)
			}
			if err := <-exited; err != nil {
				t.Fatalf("Waiting for the container: %v", err)
			}
			got, err := os.ReadFile(filepath.Join(src, "out"))
			if err != nil {
				t.Fatalf("Reading the file that the container wrote: %v", err)
			}
			if string(got) != "42\n" {
				t.Errorf("The container received %q, want %q", got, "42\n")
			}
		})

		connect := func(t *testing.T, uid uint32) {
			src, name, conf, spec := setup(t, config.HostUDSOpen, "--client-only")
			spec.Process.User = specs.User{UID: uid, GID: uid}
			// The path of the socket on the host can be too long for a
			// socket address, so bind it to a short path and rename it.
			short := filepath.Join(src, "s")
			listener, err := net.Listen("unix", short)
			if err != nil {
				t.Fatalf("Listening on %q: %v", short, err)
			}
			defer func() {
				if err := listener.Close(); err != nil {
					t.Errorf("Closing the listener: %v", err)
				}
			}()
			if err := os.Chmod(short, 0777); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(short, filepath.Join(src, name)); err != nil {
				t.Fatal(err)
			}
			runStagedContainer(t, conf, spec)
			if t.Failed() {
				return
			}
			// The connection is in the queue of the listener, because the
			// application exited with status 0.
			conn, err := listener.Accept()
			if err != nil {
				t.Fatalf("Accepting the connection of the container: %v", err)
			}
			defer func() {
				if err := conn.Close(); err != nil {
					t.Errorf("Closing the connection of the container: %v", err)
				}
			}()
			got, err := io.ReadAll(conn)
			if err != nil {
				t.Fatalf("Reading from the container: %v", err)
			}
			if string(got) != "0" {
				t.Errorf("The container sent %q, want %q", got, "0")
			}
		}
		t.Run(tc.name+"/connect", func(t *testing.T) { connect(t, 0) })
		// The umask of runsc does not restrict access to the mount.
		t.Run(tc.name+"/connect_nonroot_umask", func(t *testing.T) {
			const uid = 1000
			mapped, err := sandboxposture.UserNamespaceMapsID(uid)
			if err != nil {
				t.Fatalf("Checking whether UID %d is mapped: %v", uid, err)
			}
			if !mapped {
				skipUnlessRequired(t, "UID %d is not mapped in this user namespace", uid)
			}
			defer unix.Umask(unix.Umask(0077))
			connect(t, uid)
		})
	}
}

// TestStagedMountCheckpointRestore checks that a staged mount works, and hides
// the mount before it that it covers, after the container is restored from a
// checkpoint.
func TestStagedMountCheckpointRestore(t *testing.T) {
	for _, directfs := range []bool{true, false} {
		t.Run(map[bool]string{true: "directfs", false: "lisafs"}[directfs], func(t *testing.T) {
			conf := stagedMountConfig(t, directfs, "none")
			covered, src := t.TempDir(), t.TempDir()
			makeTree(t, src, map[string]string{"cr/marker": ""})
			dst := filepath.Join(missingDir, "cr")
			spec := newStagedSpec(t, nil, nil, "/bin/sleep", "1000")
			spec.Mounts = append(spec.Mounts,
				specs.Mount{Type: "bind", Source: covered, Destination: dst, Options: []string{"ro"}},
				specs.Mount{Type: "bind", Source: src, Destination: missingDir, Options: []string{"ro"}},
			)
			c := startStagedContainer(t, conf, spec)
			imageDir := t.TempDir()
			if err := c.Checkpoint(conf, imageDir, sandbox.CheckpointOpts{}); err != nil {
				t.Fatalf("Error checkpointing container: %v", err)
			}
			if err := c.Destroy(); err != nil {
				t.Fatalf("Error destroying container: %v", err)
			}

			_, bundleDir, cleanup, err := testutil.SetupContainer(spec, conf)
			if err != nil {
				t.Fatalf("Error setting up container: %v", err)
			}
			defer cleanup()
			r, err := container.New(conf, container.Args{
				ID:        testutil.RandomContainerID(),
				Spec:      spec,
				BundleDir: bundleDir,
			})
			if err != nil {
				t.Fatalf("Error creating container: %v", err)
			}
			defer destroyContainer(t, r)
			if err := r.Restore(conf, imageDir, sandbox.DirectIOOff, false /* background */, nil /* networkArgs */); err != nil {
				t.Fatalf("Error restoring container: %v", err)
			}
			argv := []string{"/bin/sh", "-c", "test -e " + filepath.Join(dst, "marker")}
			pid, err := r.Execute(conf, &controlapi.ExecArgs{Filename: argv[0], Argv: argv})
			if err != nil {
				t.Fatalf("Error executing %v: %v", argv, err)
			}
			ws, err := r.WaitPID(pid)
			if err != nil {
				t.Fatalf("Error waiting for %v: %v", argv, err)
			}
			if ws.ExitStatus() != 0 {
				t.Errorf("%s/marker is not visible after restore: exit status %d", dst, ws.ExitStatus())
			}
		})
	}
}
