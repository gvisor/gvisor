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

package ext4interop

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Stub all host commands, including cleanup, so these tests need no devices.
const mountStub = `#!/bin/sh
set -eu
dir=${0%/*}
cmd=${0##*/}
case "$cmd" in
    losetup) cmd=$1; echo /dev/loop-test ;;
    dmsetup) cmd=$1 ;;
esac
echo "$cmd" >> "$dir/log"
case "$cmd" in
    load) test "$3" = --table && test "$4" = '0 1 error' || exit 1 ;;
    suspend|resume) test "$2" = --nolockfs || exit 1 ;;
esac
if [ "$cmd" = "$FAIL_STEP" ] && [ ! -e "$dir/failed" ]; then
    : > "$dir/failed"
    exit 1
fi
if [ "$FAIL_STEP" = always-resume ] && [ "$cmd" = resume ]; then
    exit 1
fi
`

func stubMountGuard(t *testing.T, failStep string) (*mountGuard, string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	t.Setenv("FAIL_STEP", failStep)
	g := &mountGuard{
		losetupPath: filepath.Join(dir, "losetup"),
		dmsetupPath: filepath.Join(dir, "dmsetup"),
		mountPath:   filepath.Join(dir, "mount"),
		umountPath:  filepath.Join(dir, "umount"),
	}
	for _, path := range []string{g.losetupPath, g.dmsetupPath, g.mountPath, g.umountPath} {
		if err := os.WriteFile(path, []byte(mountStub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	img := filepath.Join(dir, "image")
	if err := os.WriteFile(img, make([]byte, 512), 0o600); err != nil {
		t.Fatal(err)
	}
	return g, img
}

func checkMountCommands(t *testing.T, want string) {
	t.Helper()
	log, err := os.ReadFile(filepath.Join(os.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(strings.Fields(string(log)), " "); got != want {
		t.Errorf("commands: got %q, want %q", got, want)
	}
}

func TestDMCreateFailure(t *testing.T) {
	g, img := stubMountGuard(t, "create")
	_, _, err := g.mountWithDM(t, img)
	g.cleanup()
	if err == nil {
		t.Fatal("mountWithDM succeeded despite failed create")
	}
	// A name collision must not remove the existing device.
	checkMountCommands(t, "-f create -d")
}

func TestDMSwitchToErrorTarget(t *testing.T) {
	for _, tc := range []struct {
		failStep string
		want     string
	}{
		{"", "load suspend resume umount remove -d"},
		{"load", "load umount remove -d"},
		{"suspend", "load suspend resume umount remove -d"},
		{"resume", "load suspend resume resume umount remove -d"},
		{"always-resume", "load suspend resume resume"},
	} {
		g, img := stubMountGuard(t, tc.failStep)
		mnt, sectors, err := g.mountWithDM(t, img)
		if err != nil {
			t.Fatal(err)
		}
		err = g.switchToErrorTarget(sectors)
		g.cleanup()
		if (err != nil) != (tc.failStep != "") {
			t.Errorf("failStep=%q: switchToErrorTarget returned %v", tc.failStep, err)
		}
		checkMountCommands(t, "-f create mount "+tc.want)
		if tc.failStep == "always-resume" {
			if _, err := os.Stat(mnt); err != nil {
				t.Errorf("mountpoint after failed recovery: %v", err)
			}
		} else if _, err := os.Stat(filepath.Dir(mnt)); !os.IsNotExist(err) {
			t.Errorf("stat mount directory after cleanup: got %v, want not found", err)
		}
	}
}
