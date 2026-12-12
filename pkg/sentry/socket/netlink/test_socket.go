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

package netlink

import (
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/port"
	"gvisor.dev/gvisor/pkg/sentry/socket/unix/transport"
)

type socketTest interface {
	Helper()
	Cleanup(func())
	Fatalf(format string, args ...any)
}

// NewTestSocket returns a socket with a private port manager and network
// namespace for protocol tests. The test owns the socket's lifetime.
func NewTestSocket(t socketTest, p Protocol) *Socket {
	t.Helper()
	s := dumpTestSocket(t)
	s.protocol = p
	s.ports = port.New()
	s.netns = inet.NewRootNamespace(nil, nil, nil)
	return s
}

func dumpTestSocket(t socketTest) *Socket {
	t.Helper()
	ctx := context.Background()
	ep := transport.NewNetlinkConnectionless()
	t.Cleanup(func() { ep.Close(ctx) })
	if err := ep.Bind(transport.Address{Addr: "test"}); err != nil {
		t.Fatalf("bind transport: %v", err)
	}
	sender, err := ep.(transport.BoundEndpoint).UnidirectionalConnect(ctx)
	if err != nil {
		t.Fatalf("connect transport: %v", err)
	}
	t.Cleanup(func() { sender.Release(ctx) })
	s := &Socket{ep: ep, connection: sender}
	t.Cleanup(s.cancelDump)
	return s
}
