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
	"gvisor.dev/gvisor/runsc/config"
)

// warnIfRootNetNS logs a warning through warnf if the sandbox takes its
// proxy link configuration from the peer and isRootNetNS reports that this
// process runs in the root network namespace. Peer mode touches no host
// interface there, but a sentry in the root network namespace is less
// isolated from the host.
func warnIfRootNetNS(conf *config.Config, isRootNetNS func() (bool, error), warnf func(format string, v ...any)) {
	if conf.Network != config.NetworkSandbox || conf.NetworkProxyConfig != config.NetworkProxyConfigPeer {
		return
	}
	isRoot, err := isRootNetNS()
	if err != nil {
		warnf("Failed to check whether the sandbox runs in the root network namespace: %v", err)
		return
	}
	if isRoot {
		warnf("The sandbox runs in the root network namespace; give it a network namespace in the OCI spec to isolate it from the host's network")
	}
}
