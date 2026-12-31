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
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/socket/unix/transport"
)

// NewTestSocket connects a protocol to a test stack without a kernel task.
// The caller must run the returned cleanup before releasing the sender and
// closing its endpoint. The socket has no file description; do not call Release.
func NewTestSocket(protocol Protocol, stack *inet.TestStack, ep transport.Endpoint, sender transport.Sender) (*Socket, func()) {
	s := &Socket{
		protocol:   protocol,
		netns:      inet.NewRootNamespace(stack, nil, nil),
		ep:         ep,
		connection: sender,
	}
	return s, s.cancelDump
}
