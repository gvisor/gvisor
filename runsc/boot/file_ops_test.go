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

package boot

import (
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
)

func TestVerifyMode(t *testing.T) {
	const allMask = linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID
	userNS := auth.NewRootUserNamespace()
	user := auth.NewUserCredentials(1000, 1000, nil, &auth.TaskCapabilities{}, userNS)
	root := auth.NewRootCredentials(userNS)
	for _, tc := range []struct {
		name    string
		creds   *auth.Credentials
		stat    linux.Statx
		want    uint32
		wantErr string
	}{
		{
			name:  "same mode",
			creds: user,
			stat:  linux.Statx{Mask: allMask, Mode: linux.S_IFREG | 0640, UID: 1000, GID: 1000},
			want:  0640,
		},
		{
			name:    "other mode",
			creds:   user,
			stat:    linux.Statx{Mask: allMask, Mode: linux.S_IFREG | 0644, UID: 1000, GID: 1000},
			want:    0640,
			wantErr: "the mode is 0644, not 0640",
		},
		{
			name:  "special bits",
			creds: user,
			stat:  linux.Statx{Mask: allMask, Mode: linux.S_IFDIR | 07777, UID: 1000, GID: 1000},
			want:  07777,
		},
		{
			// chmod(2) clears S_ISGID when the caller is not in the
			// file's group and lacks CAP_FSETID.
			name:  "set-group-ID cleared outside the group",
			creds: user,
			stat:  linux.Statx{Mask: allMask, Mode: linux.S_IFREG | 0755, UID: 1000, GID: 2000},
			want:  02755,
		},
		{
			name:    "set-group-ID kept outside the group",
			creds:   user,
			stat:    linux.Statx{Mask: allMask, Mode: linux.S_IFREG | 02755, UID: 1000, GID: 2000},
			want:    02755,
			wantErr: "the mode is 02755, not 0755",
		},
		{
			name:    "set-group-ID cleared with CAP_FSETID",
			creds:   root,
			stat:    linux.Statx{Mask: allMask, Mode: linux.S_IFREG | 0755, UID: 1000, GID: 2000},
			want:    02755,
			wantErr: "the mode is 0755, not 02755",
		},
		{
			name:    "set-group-ID cleared without owner and group",
			creds:   user,
			stat:    linux.Statx{Mask: linux.STATX_TYPE | linux.STATX_MODE, Mode: linux.S_IFREG | 0755},
			want:    02755,
			wantErr: "the mode is 0755, not 02755",
		},
		{
			name:    "symlink",
			creds:   user,
			stat:    linux.Statx{Mask: allMask, Mode: linux.S_IFLNK | 0777, UID: 1000, GID: 1000},
			want:    0777,
			wantErr: "is a symlink",
		},
		{
			name:    "unknown type",
			creds:   user,
			stat:    linux.Statx{Mask: linux.STATX_MODE, Mode: 0640},
			want:    0640,
			wantErr: "type is unknown",
		},
		{
			name:    "unknown mode",
			creds:   user,
			stat:    linux.Statx{Mask: linux.STATX_TYPE, Mode: linux.S_IFREG | 0640},
			want:    0640,
			wantErr: "mode is unknown",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyMode(tc.creds, tc.stat, tc.want)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("verifyMode() failed: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("verifyMode() error = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestCheckRegularFile(t *testing.T) {
	for _, tc := range []struct {
		name    string
		stat    linux.Statx
		wantErr string
	}{
		{name: "regular", stat: linux.Statx{Mask: linux.STATX_TYPE, Mode: linux.S_IFREG}},
		{name: "directory", stat: linux.Statx{Mask: linux.STATX_TYPE, Mode: linux.S_IFDIR}, wantErr: linuxerr.EISDIR.Error()},
		{name: "symlink", stat: linux.Statx{Mask: linux.STATX_TYPE, Mode: linux.S_IFLNK}, wantErr: "a symlink is already there"},
		{name: "named pipe", stat: linux.Statx{Mask: linux.STATX_TYPE, Mode: linux.S_IFIFO}, wantErr: "not a regular file"},
		{name: "character device", stat: linux.Statx{Mask: linux.STATX_TYPE, Mode: linux.S_IFCHR}, wantErr: "not a regular file"},
		{name: "unknown type", stat: linux.Statx{Mode: linux.S_IFREG}, wantErr: "type of the file that is already there is unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkRegularFile(tc.stat)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("checkRegularFile() failed: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("checkRegularFile() error = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}
