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

package container

import (
	"path/filepath"
	"testing"

	controlserver "gvisor.dev/gvisor/pkg/control/server"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
)

// containerManager fakes the sandbox's control RPC receiver, and its name
// matches it.
type containerManager struct {
	mu     sync.Mutex
	calls  []sentryapi.RaiseCPUCountArgs
	err    error
	onCall func()
}

func (cm *containerManager) RaiseCPUCount(args *sentryapi.RaiseCPUCountArgs, _ *struct{}) error {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	if cm.onCall != nil {
		cm.onCall()
	}
	cm.calls = append(cm.calls, *args)
	return cm.err
}

func (cm *containerManager) quotas() []int64 {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	var quotas []int64
	for _, c := range cm.calls {
		quotas = append(quotas, c.CPUQuota)
	}
	return quotas
}

func startFakeSentry(t *testing.T, cm *containerManager) string {
	t.Helper()
	socketPath := filepath.Join(t.TempDir(), "control.sock")
	server, err := controlserver.Create(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Stop(0) })
	server.Register(cm)
	server.StartServing()
	return socketPath
}
