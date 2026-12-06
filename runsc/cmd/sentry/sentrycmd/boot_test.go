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

package sentrycmd

import (
	"errors"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
)

func TestAddressRandomizationWarnings(t *testing.T) {
	setting := func(val string) func() ([]byte, error) {
		return func() ([]byte, error) { return []byte(val), nil }
	}
	readError := func() ([]byte, error) { return nil, errors.New("read error") }
	for _, test := range []struct {
		name       string
		persona    uintptr
		personaErr error
		read       func() ([]byte, error)
		want       []string
	}{
		{
			name: "Random",
			read: setting("2\n"),
		},
		{
			name: "SettingOne",
			read: setting("1\n"),
		},
		{
			name: "SettingZero",
			read: setting("0"),
			want: []string{"is 0"},
		},
		{
			name: "SettingZeroNewline",
			read: setting("0\n"),
			want: []string{"is 0"},
		},
		{
			name: "SettingReadError",
			read: readError,
			want: []string{"Cannot check host setting"},
		},
		{
			name:    "AddrNoRandomize",
			persona: linux.ADDR_NO_RANDOMIZE,
			read:    setting("2\n"),
			want:    []string{"ADDR_NO_RANDOMIZE"},
		},
		{
			name:    "OtherPersonality",
			persona: linux.PER_BSD,
			read:    setting("2\n"),
		},
		{
			name:       "PersonalityError",
			personaErr: errors.New("personality error"),
			read:       setting("2\n"),
			want:       []string{"personality failed"},
		},
		{
			name:    "Both",
			persona: linux.ADDR_NO_RANDOMIZE,
			read:    setting("0\n"),
			want:    []string{"ADDR_NO_RANDOMIZE", "is 0"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := addressRandomizationWarnings(test.persona, test.personaErr, test.read)
			if len(got) != len(test.want) {
				t.Fatalf("got warnings %q, want %d warnings containing %q", got, len(test.want), test.want)
			}
			for i, w := range got {
				if !strings.HasPrefix(w, "SECURITY: ") || !strings.Contains(w, test.want[i]) {
					t.Errorf("got warning %q, want a SECURITY: warning containing %q", w, test.want[i])
				}
			}
		})
	}
}
