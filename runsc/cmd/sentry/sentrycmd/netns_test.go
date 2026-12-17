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
	"fmt"
	"strings"
	"testing"

	"gvisor.dev/gvisor/runsc/config"
)

func TestWarnIfRootNetNS(t *testing.T) {
	errCheck := errors.New("check failed")
	for _, tc := range []struct {
		name        string
		network     config.NetworkType
		proxyConfig config.NetworkProxyConfigSource
		isRoot      bool
		err         error
		wantChecked bool
		wantWarning string
	}{
		{
			name:        "peer in root namespace",
			network:     config.NetworkSandbox,
			proxyConfig: config.NetworkProxyConfigPeer,
			isRoot:      true,
			wantChecked: true,
			wantWarning: "The sandbox runs in the root network namespace",
		},
		{
			name:        "peer in other namespace",
			network:     config.NetworkSandbox,
			proxyConfig: config.NetworkProxyConfigPeer,
			wantChecked: true,
		},
		{
			name:        "peer check fails",
			network:     config.NetworkSandbox,
			proxyConfig: config.NetworkProxyConfigPeer,
			err:         errCheck,
			wantChecked: true,
			wantWarning: "Failed to check whether the sandbox runs in the root network namespace: check failed",
		},
		{
			name:        "netns",
			network:     config.NetworkSandbox,
			proxyConfig: config.NetworkProxyConfigNetNS,
			isRoot:      true,
		},
		{
			name:        "host network",
			network:     config.NetworkHost,
			proxyConfig: config.NetworkProxyConfigPeer,
			isRoot:      true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := &config.Config{Network: tc.network, NetworkProxyConfig: tc.proxyConfig}
			checked := false
			var warnings []string
			warnIfRootNetNS(conf, func() (bool, error) {
				checked = true
				return tc.isRoot, tc.err
			}, func(format string, v ...any) {
				warnings = append(warnings, fmt.Sprintf(format, v...))
			})
			if checked != tc.wantChecked {
				t.Errorf("checked = %t, want %t", checked, tc.wantChecked)
			}
			switch {
			case tc.wantWarning == "" && len(warnings) != 0:
				t.Errorf("warnings = %q, want none", warnings)
			case tc.wantWarning != "" && (len(warnings) != 1 || !strings.HasPrefix(warnings[0], tc.wantWarning)):
				t.Errorf("warnings = %q, want one starting with %q", warnings, tc.wantWarning)
			}
		})
	}
}
