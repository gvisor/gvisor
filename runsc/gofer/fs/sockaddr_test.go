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

package fs

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestBindAndConnectPath(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, tc := range []struct {
		name string
		path string
		want error
	}{
		{name: "short", path: "s"},
		{name: "at_sign", path: "@s"},
		{name: "with_nul", path: strings.Repeat("s", 107)},
		{name: "without_nul", path: strings.Repeat("s", 108)},
		{name: "too_long", path: strings.Repeat("s", 109), want: unix.EINVAL},
		{name: "empty", path: "", want: unix.EINVAL},
		// These are not addresses in the abstract namespace.
		{name: "leading_nul", path: "\x00s", want: unix.EINVAL},
		{name: "inner_nul", path: "s\x00s", want: unix.EINVAL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var socks [2]int
			for i := range socks {
				var err error
				if socks[i], err = unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0); err != nil {
					t.Fatalf("unix.Socket() failed: %v", err)
				}
				defer func() {
					if err := unix.Close(socks[i]); err != nil {
						t.Errorf("unix.Close() failed: %v", err)
					}
				}()
			}
			if err := bindPath(socks[0], tc.path); err != tc.want {
				t.Fatalf("bindPath(%q) = %v, want %v", tc.path, err, tc.want)
			}
			if tc.want == nil {
				if fi, err := os.Lstat(tc.path); err != nil || fi.Mode().Type() != os.ModeSocket {
					t.Fatalf("os.Lstat(%q) = %v, %v, want a socket", tc.path, fi, err)
				}
				if err := unix.Listen(socks[0], 1); err != nil {
					t.Fatalf("unix.Listen() failed: %v", err)
				}
			}
			if err := connectPath(socks[1], tc.path); err != tc.want {
				t.Errorf("connectPath(%q) = %v, want %v", tc.path, err, tc.want)
			}
		})
	}
}
